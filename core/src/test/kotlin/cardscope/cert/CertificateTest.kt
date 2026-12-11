package cardscope.cert

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** All certificates here are made up. */
fun resource(name: String): ByteArray = object {}.javaClass.getResource("/$name")!!.readBytes()

class CertificateTest {
    private val signing = Certificate.parse(resource("signing.der"))
    private val encryption = Certificate.parse(resource("encryption.der"))
    private val tbs = "Certificate/tbsCertificate"

    /** The expected files are the output of `openssl asn1parse -inform der -in <file> -i`. */
    @Test
    fun offsetsAndLengthsMatchOpensslAsn1parse() {
        val line = Regex("""^\s*(\d+):d=(\d+)\s+hl=(\d+) l=\s*(\d+) (cons|prim):.*$""")
        for (name in listOf("signing", "encryption", "ca")) {
            val expected = resource("$name.asn1parse.txt").decodeToString().trim().lines().map {
                line.matchEntire(it)!!.groupValues.drop(1)
            }
            val actual = Certificate.parse(resource("$name.der")).elements.filter { !it.encapsulated }.map {
                val n = it.node
                listOf("${n.offset}", "${it.depth}", "${n.headerLength}", "${n.length}", if (n.constructed) "cons" else "prim")
            }
            assertEquals(expected, actual, name)
        }
    }

    @Test
    fun namesTheUsualFields() {
        for (field in listOf(
            "version", "serialNumber", "signature", "issuer", "validity/notBefore", "validity/notAfter", "subject",
            "subject/RDN commonName/attribute/commonName", "subjectPublicKeyInfo/algorithm",
            "subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/modulus", "extensions/list/keyUsage/extnValue/keyUsageBits",
        )) {
            assertTrue(signing.find("$tbs/$field") != null, field)
        }
        assertTrue(signing.find("Certificate/signatureAlgorithm") != null)
        assertTrue(signing.find("Certificate/signatureValue") != null)
        assertEquals(257, signing.find("$tbs/subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/modulus")!!.node.length)
        assertEquals(listOf("digitalSignature"), signing.keyUsage)
        assertEquals(listOf("keyEncipherment", "dataEncipherment"), encryption.keyUsage)
    }

    @Test
    fun keepsUnknownExtensions() {
        val unknown = signing.find("$tbs/extensions/list/1.3.6.1.4.1.99999.1/extnValue/value")!!
        assertEquals("made-up private value", signing.value(unknown, revealed = true))
        assertNull(signing.value(unknown, revealed = false))
    }

    @Test
    fun revealsValues() {
        val name = signing.find("$tbs/subject/RDN commonName/attribute/commonName")!!
        assertEquals("測試用戶", signing.value(name, revealed = true))
        assertNull(signing.value(name, revealed = false))
    }

    @Test
    fun readsPemWithSeveralCertificates() {
        val pem = listOf("signing.der", "encryption.der").joinToString("\n") {
            "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(resource(it)) + "\n-----END CERTIFICATE-----\n"
        }
        val read = CertificateFile.read(pem.toByteArray())
        assertEquals(2, read.size)
        assertTrue(read[0].der.contentEquals(signing.der))
        assertEquals(1, CertificateFile.read(signing.der).size)
    }

    @Test
    fun rejectsBrokenInput() {
        val der = signing.der
        assertFailsWith<Asn1Exception> { Certificate.parse(der.copyOf(der.size - 1)) }
        assertFailsWith<Asn1Exception> { Certificate.parse(der + 0) }
        assertFailsWith<Asn1Exception> { Certificate.parse(byteArrayOf(0x30, 0x80.toByte(), 0, 0)) }
        assertFailsWith<Asn1Exception> { Certificate.parse(ByteArray(0)) }
        val deep = (1..40).fold(byteArrayOf(5, 0)) { inner, _ -> byteArrayOf(0x30, inner.size.toByte()) + inner }
        assertFailsWith<Asn1Exception> { Certificate.parse(deep) }
    }

    @Test
    fun otherDerIsShownWithEverythingMasked() {
        // SEQUENCE { OCTET STRING "secret" }
        val other = Certificate.parse(byteArrayOf(0x30, 8, 4, 6) + "secret".toByteArray())
        assertFalse(other.isX509)
        assertNull(other.value(other.elements[1], revealed = false))
        assertFalse("736563726574" in other.maskedReport())
        assertContains(other.hex(other.root, revealed = false), "30 08 04 06 ·· ·· ·· ·· ·· ··")
    }

    @Test
    fun textCannotRearrangeTheScreen() {
        // SEQUENCE { UTF8String "a\nb" + a right-to-left override }
        val text = "a\n‮b".toByteArray()
        val odd = Certificate.parse(byteArrayOf(0x30, (text.size + 2).toByte(), 12, text.size.toByte()) + text)
        assertEquals("a\\u000a\\u202eb", odd.value(odd.elements[1], revealed = true))
    }

    @Test
    fun comparesFieldByField() {
        val report = compare(signing, encryption)
        assertContains(report, "tbsCertificate/issuer/RDN countryName/attribute/countryName")
        val lines = report.lines()
        fun verdict(path: String) = lines[lines.indexOf(path) + 1].substringAfterLast("  ")
        assertEquals("same", verdict("tbsCertificate/issuer/RDN countryName/attribute/countryName"))
        assertEquals("differs", verdict("tbsCertificate/serialNumber"))
        assertEquals("differs", verdict("signatureValue"))
    }
}
