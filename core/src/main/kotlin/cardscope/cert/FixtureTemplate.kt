package cardscope.cert

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.Charset
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.time.format.ResolverStyle
import java.time.temporal.ChronoUnit
import kotlin.math.roundToInt

/*
 * The shape of a certificate as JSON, for building a fake one with the same layout. It has its own list of
 * what may be copied, and does not follow what the viewer shows in clear: a value not on the list below is
 * described (how long, what kinds of characters) and never copied.
 *
 *  - OIDs, wherever they are
 *  - the algorithm identifiers and the issuer's name
 *  - the critical flags
 *  - key usage, extended key usage and basic constraints
 *  - the RSA public exponent, and the size of the modulus in bits
 */

private const val TBS = "Certificate/tbsCertificate"
private const val EXPONENT = "$TBS/subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/publicExponent"
private const val MODULUS = "$TBS/subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/modulus"
private const val ISSUER = "$TBS/issuer"
private val ALGORITHMS = listOf("$TBS/signature", "Certificate/signatureAlgorithm", "$TBS/subjectPublicKeyInfo/algorithm")
private val EXTENSION = Regex("""$TBS/extensions/list/([^/]+?)( \d+)?/(.+)""")

fun Certificate.fixtureTemplate(): String = StringBuilder().also { out ->
    val template = LinkedHashMap<String, Any>()
    template["format"] = "cardscope-fixture-template"
    template["formatVersion"] = 1
    template["x509"] = isX509
    validityYears()?.let { template["validityYears"] = it }
    template["root"] = TemplateBuilder(this).element(root)
    writeJson(out, template, 0)
    out.append('\n')
}.toString()

private class TemplateBuilder(private val certificate: Certificate) {
    private val der = certificate.der

    fun element(e: Element): Map<String, Any> {
        val n = e.node
        val out = shape(n, e.name)
        if (e.path == MODULUS && certificate.isX509) out["modulusBits"] = bitLength(n.content(der))
        when {
            e.children.isNotEmpty() -> out["children"] = e.children.map(::element)
            n.constructed -> out["children"] = emptyList<Any>()
            allowed(e) -> clear(out, e.node, certificate.value(e, revealed = true))
            // A string inside an extension may wrap more DER than the viewer opens.
            else -> wrapped(n)?.takeIf { e.path.startsWith("$TBS/extensions/") }?.let { out["children"] = listOf(inner(it)) }
                ?: hide(out, n)
        }
        return out
    }

    /** An element the viewer has no name for: only its OIDs are copied. */
    private fun inner(n: Node): Map<String, Any> {
        val out = shape(n, n.typeName)
        val inside = wrapped(n)
        when {
            n.constructed -> out["children"] = n.children.map(::inner)
            isOid(n) -> clear(out, n, oidText(n))
            inside != null -> out["children"] = listOf(inner(inside))
            else -> hide(out, n)
        }
        return out
    }

    private fun shape(n: Node, name: String): LinkedHashMap<String, Any> {
        val out = LinkedHashMap<String, Any>()
        out["name"] = name
        out["class"] = listOf("universal", "application", "context", "private")[n.tagClass]
        out["tag"] = n.tagNumber
        out["constructed"] = n.constructed
        out["headerLength"] = n.headerLength
        out["length"] = n.length
        // The one byte of a bit string that is not part of its value.
        if (n.isUniversal(3) && !n.constructed && n.length > 0) out["unusedBits"] = der[n.contentOffset].toInt() and 0xFF
        return out
    }

    private fun allowed(e: Element): Boolean {
        val n = e.node
        if (isOid(n)) return true
        if (!certificate.isX509) return false
        if (ALGORITHMS.any { e.path.startsWith("$it/") }) return true
        // The viewer leaves an issuer of an unexpected shape masked, and so does this.
        if (e.path.startsWith("$ISSUER/")) return e.clear
        if (e.path == EXPONENT) return true
        val (extension, _, field) = EXTENSION.matchEntire(e.path)?.destructured ?: return false
        if (field == "critical") return n.isUniversal(1)
        if (!field.startsWith("extnValue/")) return false
        return when (extension) {
            "keyUsage" -> n.isUniversal(3)
            "basicConstraints" -> n.isUniversal(1) || n.isUniversal(2)
            // Extended key usage holds OIDs only, which are copied above.
            else -> false
        }
    }

    private fun isOid(n: Node) = n.isUniversal(6) && !n.constructed && oidText(n) != "(invalid OID)"

    private fun oidText(n: Node) = Oids.decode(n.content(der))

    private fun clear(out: MutableMap<String, Any>, n: Node, value: String?) {
        if (value != null && value.isNotEmpty()) out["value"] = value
        out["hex"] = n.content(der).joinToString("") { "%02x".format(it) }
    }

    private fun hide(out: MutableMap<String, Any>, n: Node) {
        val hidden = LinkedHashMap<String, Any>()
        hidden["bytes"] = n.length
        if (n.tagClass == 0 && n.tagNumber in TIMES) {
            hidden["time"] = n.typeName
        } else {
            text(n)?.let { s ->
                hidden["characters"] = s.codePointCount(0, s.length)
                val present = s.codePoints().toArray().map(::characterClass).toSet()
                hidden["classes"] = CLASSES.filter { it in present }
            }
        }
        out["hidden"] = hidden
    }

    /** The text of a hidden value, to count its characters; null for what is not text. */
    private fun text(n: Node): String? {
        val bytes = n.content(der)
        if (n.tagClass != 0) {
            // An implicitly tagged string, such as an email address in subjectAltName.
            return if (bytes.isNotEmpty() && bytes.all { it in 0x20..0x7E }) String(bytes, Charsets.US_ASCII) else null
        }
        val charset = STRINGS[n.tagNumber] ?: return null
        return try {
            Charset.forName(charset).newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            null
        }
    }

    /**
     * The element wrapped in an OCTET STRING or BIT STRING. Only a SEQUENCE or SET that fills it counts:
     * a hash or a key must not be taken for DER, which would copy some of its bytes as tags and lengths.
     */
    private fun wrapped(n: Node): Node? {
        if (n.constructed || !(n.isUniversal(3) || n.isUniversal(4))) return null
        val skip = if (n.isUniversal(3)) 1 else 0
        val from = n.contentOffset + skip
        if (from >= n.end || (skip == 1 && der[n.contentOffset] != 0.toByte())) return null
        return Asn1.readOrNull(der, from, n.end)
            ?.takeIf { it.end == n.end && it.tagClass == 0 && it.constructed && it.tagNumber in 16..17 }
    }

    private fun bitLength(modulus: ByteArray): Int {
        val first = modulus.indexOfFirst { it != 0.toByte() }
        if (first < 0) return 0
        return (modulus.size - first - 1) * 8 + (32 - Integer.numberOfLeadingZeros(modulus[first].toInt() and 0xFF))
    }

    private companion object {
        val TIMES = setOf(23, 24)
        val STRINGS = mapOf(
            12 to "UTF-8", 18 to "US-ASCII", 19 to "US-ASCII", 20 to "ISO-8859-1", 22 to "US-ASCII", 26 to "US-ASCII",
            28 to "UTF-32BE", 30 to "UTF-16BE",
        )
        val CLASSES = listOf("digits", "latin", "cjk", "other")
        val CJK = setOf(
            Character.UnicodeScript.HAN, Character.UnicodeScript.HIRAGANA, Character.UnicodeScript.KATAKANA,
            Character.UnicodeScript.HANGUL, Character.UnicodeScript.BOPOMOFO,
        )

        fun characterClass(c: Int) = when {
            c in '0'.code..'9'.code -> "digits"
            c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code -> "latin"
            Character.UnicodeScript.of(c) in CJK -> "cjk"
            else -> "other"
        }
    }
}

/** From notBefore to notAfter, to the nearest year: certificates often end a day short. */
private fun Certificate.validityYears(): Int? {
    if (!isX509) return null
    val from = time("$TBS/validity/notBefore") ?: return null
    val to = time("$TBS/validity/notAfter") ?: return null
    return (ChronoUnit.DAYS.between(from, to) / 365.2425).roundToInt()
}

private fun Certificate.time(path: String): LocalDateTime? {
    val n = find(path)?.node ?: return null
    var s = String(n.content(der), Charsets.US_ASCII)
    // A two digit year: 50 and above are in the last century (RFC 5280).
    if (n.isUniversal(23)) s = (if (s.take(2) >= "50") "19" else "20") + s
    return try {
        LocalDateTime.parse(s, DateTimeFormatter.ofPattern("uuuuMMddHHmmss'Z'").withResolverStyle(ResolverStyle.STRICT))
    } catch (e: DateTimeParseException) {
        null
    }
}

/** The extensions the template describes but does not copy, each with what to weigh before copying it. */
fun Certificate.hiddenExtensions(): List<Pair<String, String>> =
    elements.mapNotNull { e ->
        val match = Regex("""$TBS/extensions/list/([^/]+)""").matchEntire(e.path) ?: return@mapNotNull null
        val label = match.groupValues[1]
        val name = label.replace(Regex(""" \d+$"""), "")
        if (name in setOf("keyUsage", "extKeyUsage", "basicConstraints")) return@mapNotNull null
        label to (EXTENSION_NOTES[name] ?: "Unknown extension: its meaning and whose it is are not known.")
    }

private val EXTENSION_NOTES = mapOf(
    "authorityKeyIdentifier" to "Names the issuer's key: the same for everyone with this issuer. A fixture makes its own for its fake CA.",
    "subjectKeyIdentifier" to "A hash of your public key, so it identifies you. A fixture computes its own.",
    "cRLDistributionPoints" to "Where revocation lists are. The address may be one of many partitions, which narrows down your serial number.",
    "authorityInfoAccess" to "The issuer's public addresses. Likely the same for everyone with this issuer.",
    "certificatePolicies" to "The issuer's policy: its OIDs are already copied; any address or text is not.",
    "subjectAltName" to "About you, such as an email address. Keep hidden; a filler of the same length does.",
    "subjectDirectoryAttributes" to "About you; may hold part of your ID number. Keep hidden.",
)

/** Maps, lists, strings, numbers and booleans. An object without objects in it goes on one line. */
private fun writeJson(out: StringBuilder, value: Any?, indent: Int) {
    fun nested(v: Any?): Boolean = v is List<*> && v.any { it is Map<*, *> } || v is Map<*, *> && v.containsKey("root")
    when (value) {
        is Map<*, *> -> {
            val long = value.values.any(::nested) || "root" in value
            val pad = if (long) "\n" + " ".repeat(indent + 1) else " "
            out.append('{')
            value.entries.forEachIndexed { i, (k, v) ->
                if (i > 0) out.append(',')
                out.append(pad)
                writeJson(out, k, indent + 1)
                out.append(": ")
                writeJson(out, v, indent + 1)
            }
            out.append(if (long) "\n" + " ".repeat(indent) else " ").append('}')
        }
        is List<*> -> {
            val long = value.any { it is Map<*, *> }
            val pad = if (long) "\n" + " ".repeat(indent + 1) else ""
            out.append('[')
            value.forEachIndexed { i, v ->
                if (i > 0) out.append(if (long) "," else ", ")
                out.append(pad)
                writeJson(out, v, indent + 1)
            }
            out.append(if (long) "\n" + " ".repeat(indent) else "").append(']')
        }
        is String -> {
            out.append('"')
            for (c in value) {
                when {
                    c == '"' || c == '\\' -> out.append('\\').append(c)
                    c < ' ' -> out.append("\\u%04x".format(c.code))
                    else -> out.append(c)
                }
            }
            out.append('"')
        }
        else -> out.append(value)
    }
}
