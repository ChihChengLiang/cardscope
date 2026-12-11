package cardscope.cert

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class MaskingTest {
    private val certificates = listOf("signing.der", "encryption.der").map { Certificate.parse(resource(it)) }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** Every personal value of the certificate, as text or as hex. */
    private fun secrets(c: Certificate): List<String> {
        val tbs = "Certificate/tbsCertificate"
        val leaves = listOf(
            "$tbs/serialNumber", "$tbs/validity/notBefore", "$tbs/validity/notAfter",
            "$tbs/subject/RDN commonName/attribute/commonName", "$tbs/subject/RDN serialNumber/attribute/serialNumber",
            "$tbs/subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/modulus", "Certificate/signatureValue",
        ).map { c.find(it)!! }
        val hexes = leaves.map { hex(it.node.content(c.der)) }
        // Any 8 bytes of a long value, and short values whole.
        val pieces = hexes.flatMap { h -> if (h.length <= 16) listOf(h) else h.chunked(16).filter { it.length == 16 } }
        val texts = listOf("測試用戶", "9999999999999999", "made-up", "example.invalid", "999999") +
            leaves.mapNotNull { c.value(it, revealed = true) }
        return pieces + texts
    }

    private fun assertNoSecrets(c: Certificate, output: String) {
        val text = output.lowercase()
        // Also across the spaces and line breaks of a hex dump, with its offsets taken out.
        val dump = text.lines().joinToString("") { it.trim().replaceFirst(Regex("^\\d+ {2}"), "").replace(" ", "") }
        for (secret in secrets(c)) {
            val s = secret.lowercase()
            assertFalse(s in text, "shows $secret")
            if (s.all { it in "0123456789abcdef" } && s.length >= 16) assertFalse(s in dump, "dumps $secret")
        }
    }

    @Test
    fun maskedReportHoldsNoPersonalValue() {
        for (c in certificates) assertNoSecrets(c, c.maskedReport())
    }

    @Test
    fun maskedHexTableAndComparisonHoldNoPersonalValue() {
        for (c in certificates) {
            for (e in c.elements) assertNoSecrets(c, c.hex(e, revealed = false))
            for (e in c.elements) assertNoSecrets(c, c.line(e, revealed = false))
            assertNoSecrets(c, c.circuitTable())
        }
        val comparison = compare(certificates[0], certificates[1])
        for (c in certificates) assertNoSecrets(c, comparison)
    }

    /** The check above does fail when values are revealed. */
    @Test
    fun revealedValuesWouldBeCaught() {
        val c = certificates[0]
        assertFailsWith<AssertionError> { assertNoSecrets(c, c.hex(c.root, revealed = true)) }
        assertFailsWith<AssertionError> { assertNoSecrets(c, c.elements.joinToString("\n") { c.line(it, revealed = true) }) }
    }

    @Test
    fun showsTheNonPersonalValues() {
        val report = certificates[0].maskedReport()
        for (shown in listOf("Fake Test CA", "= TW", "sha256WithRSAEncryption", "rsaEncryption", "digitalSignature", "commonName")) {
            assertContains(report, shown)
        }
        assertTrue("•••" in report)
    }

    @Test
    fun maskedBytesAreAllTheContentOfMaskedValues() {
        val c = certificates[0]
        val masked = c.elements.filter { it.children.isEmpty() && !it.clear }.sumOf { it.node.length }
        assertTrue(c.hex(c.root, revealed = false).split("··").size - 1 == masked)
    }
}
