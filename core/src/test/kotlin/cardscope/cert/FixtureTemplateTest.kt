package cardscope.cert

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** All certificates here are made up. */
class FixtureTemplateTest {
    private val certificates = listOf("signing.der", "encryption.der", "ca.der").map { Certificate.parse(resource(it)) }
    private val signing = certificates[0]
    private val ca = certificates[2]

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** Everything that was put into the made-up certificates and must stay out of a template. */
    private val planted = listOf(
        "測試用戶", "9999999999999999", "made-up", "example.invalid", "999999", "王小明", "ab-é", "424242",
        "假的 CA 7\u0000",
    )

    /** The template's elements, each with its path of names. */
    private fun elements(template: String): List<Pair<String, Map<*, *>>> {
        fun walk(e: Map<*, *>, path: String): List<Pair<String, Map<*, *>>> =
            listOf(path to e) + (e["children"] as List<*>?).orEmpty().flatMap {
                val child = it as Map<*, *>
                walk(child, "$path/${child["name"]}")
            }
        val root = (Json(template).value() as Map<*, *>)["root"] as Map<*, *>
        return walk(root, root["name"] as String)
    }

    /** The paths whose value was copied. */
    private fun copied(c: Certificate) = elements(c.fixtureTemplate()).filter { "hex" in it.second }.map { it.first }

    private fun may(path: String, e: Map<*, *>): Boolean {
        val tbs = "Certificate/tbsCertificate"
        val list = "$tbs/extensions/list"
        return (e["class"] == "universal" && e["tag"] == 6) ||
            listOf("$tbs/signature/", "Certificate/signatureAlgorithm/", "$tbs/subjectPublicKeyInfo/algorithm/", "$tbs/issuer/")
                .any { path.startsWith(it) } ||
            path.endsWith("/RSAPublicKey/publicExponent") ||
            path == "$tbs/version/INTEGER" ||
            path.startsWith(list) && path.endsWith("/critical") ||
            listOf("keyUsage", "basicConstraints", "extKeyUsage").any { path.startsWith("$list/$it/extnValue/") }
    }

    /** What a hidden value would look like: whole, and any 8 bytes of a long one. */
    private fun pieces(content: ByteArray): List<String> {
        val h = hex(content)
        return if (h.length <= 16) listOf(h) else h.chunked(16).filter { it.length == 16 }
    }

    @Test
    fun noHiddenValueAppears() {
        for (c in certificates) {
            val template = c.fixtureTemplate()
            val shown = elements(template)
            val everyCopied = shown.mapNotNull { it.second["hex"] as String? }
            val everyHex = everyCopied.joinToString("|")
            // Nothing is copied outside the list, and a hidden element has only its description.
            for ((path, e) in shown) {
                if ("hex" in e || "value" in e) assertTrue(may(path, e), "copied $path")
                (e["hidden"] as Map<*, *>?)?.let { hidden ->
                    assertTrue(hidden.keys.all { it in setOf("bytes", "characters", "classes", "time") }, path)
                }
            }
            // Every value that the template does not copy, looked for as bytes and as text.
            // A string that wraps DER is described by its parts, not by itself.
            val opened = shown.filter { "children" in it.second }.map { it.first }.toSet()
            val leaves = c.elements.filter { it.children.isEmpty() && it.node.length >= 3 && it.path !in opened }
            for (e in leaves) {
                val content = e.node.content(c.der)
                if (hex(content) in everyCopied) continue
                for (piece in pieces(content)) {
                    // Such as the issuer's country, which the subject repeats.
                    if (piece in everyHex) continue
                    assertFalse(piece in template.lowercase(), "hex of ${e.path}")
                }
                val text = c.value(e, revealed = true)!!
                if (text.length >= 6 && shown.none { text == it.second["value"] }) assertFalse(text in template, "text of ${e.path}")
            }
            for (secret in planted) {
                assertFalse(secret in template, secret)
                assertFalse(hex(secret.toByteArray()) in template.lowercase(), "hex of $secret")
            }
        }
    }

    /** The planted values are in the certificates, so the search above has something to find. */
    @Test
    fun plantedValuesAreThere() {
        val all = certificates.joinToString("") { hex(it.der) }
        for (secret in planted.dropLast(1)) {
            assertTrue(hex(secret.toByteArray()) in all || secret == "424242", secret)
        }
    }

    @Test
    fun rebuildingGivesTheSameShape() {
        for (c in certificates) {
            val template = c.fixtureTemplate()
            val rebuilt = Certificate.parse(FixtureBuilder.build(template))
            fun shape(x: Certificate) = x.elements.map {
                val n = it.node
                listOf(it.path, n.offset, it.depth, n.identifier, n.tagNumber, n.constructed, n.headerLength, n.length, it.encapsulated)
            }
            assertEquals(shape(c), shape(rebuilt))
            // Wrapped DER, unused bits, character counts and classes, and the validity span as well.
            assertEquals(template, rebuilt.fixtureTemplate())
        }
    }

    /** The filler is filler: nothing of the original's values is in the rebuilt certificate. */
    @Test
    fun rebuiltHoldsNoHiddenValue() {
        for (c in certificates) {
            val rebuilt = String(FixtureBuilder.build(c.fixtureTemplate()), Charsets.UTF_8)
            for (secret in listOf("測試用戶", "9999999999999999", "made-up", "example.invalid", "王小明")) {
                assertFalse(secret in rebuilt, secret)
            }
        }
    }

    @Test
    fun copiesWhatIsOnTheList() {
        val template = signing.fixtureTemplate()
        for (shown in listOf("\"Fake Test CA\"", "\"TW\"", "sha256WithRSAEncryption", "rsaEncryption", "digitalSignature", "65537")) {
            assertContains(template, shown)
        }
        assertContains(template, "\"modulusBits\": 2048")
        assertContains(template, "\"validityYears\": 5")
        // An OID inside a hidden extension.
        assertContains(copied(signing).joinToString("\n"), "subjectDirectoryAttributes/extnValue/value/")
        val constraints = copied(ca).filter { "/basicConstraints/" in it }
        assertEquals(4, constraints.size, constraints.toString()) // the OID, critical, cA and the path length
        assertContains(ca.fixtureTemplate(), "emailProtection")
    }

    @Test
    fun copiesTheVersion() {
        assertContains(copied(signing), "Certificate/tbsCertificate/version/INTEGER")
    }

    @Test
    fun opensDerWrappedTwice() {
        val elements = elements(ca.fixtureTemplate())
        // The made-up extension holds an OCTET STRING that wraps a SEQUENCE of an OID and a name.
        val inside = elements.filter { it.first.startsWith("Certificate/tbsCertificate/extensions/list/1.3.6.1.4.1.99999.2/extnValue/value/") }
        val name = inside.single { it.second["tag"] == 12 }
        assertEquals(1, inside.count { it.second["tag"] == 6 && "hex" in it.second })
        val hidden = assertNotNull(name.second["hidden"]) as Map<*, *>
        val planted = "王小明 12 ab-é"
        assertEquals(planted.length, hidden["characters"])
        assertEquals(planted.toByteArray().size, hidden["bytes"])
        assertEquals(listOf("digits", "latin", "cjk", "other"), hidden["classes"])
    }

    @Test
    fun saysWhichExtensionsItHid() {
        assertEquals(
            listOf("subjectAltName", "subjectKeyIdentifier", "authorityKeyIdentifier", "1.3.6.1.4.1.99999.1", "subjectDirectoryAttributes"),
            signing.hiddenExtensions().map { it.first },
        )
        assertContains(ca.hiddenExtensions().map { it.first }, "cRLDistributionPoints")
    }

    @Test
    fun otherDerCopiesOidsOnly() {
        // SEQUENCE { OID 2.5.4.3, UTF8String "secret" }
        val der = byteArrayOf(0x30, 13, 6, 3, 0x55, 4, 3, 12, 6) + "secret".toByteArray()
        val template = Certificate.parse(der).fixtureTemplate()
        assertFalse("secret" in template)
        assertContains(template, "550403")
        assertContains(template, "\"x509\": false")
        assertEquals(der.size, FixtureBuilder.build(template).size)
    }
}
