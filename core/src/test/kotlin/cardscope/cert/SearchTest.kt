package cardscope.cert

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals

/** All certificates here are made up. */
class SearchTest {
    private val signing = Certificate.parse(resource("signing.der"))
    private val exponent = "Certificate/tbsCertificate/subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/publicExponent"

    private fun paths(query: String, revealed: Boolean = false) = signing.search(query, revealed).map { it.path }

    @Test
    fun findsThePublicExponentByValueAndByName() {
        assertEquals(listOf(exponent), paths("65537"))
        assertEquals(listOf(exponent), paths("public exponent"))
        assertContains(paths("3 bytes"), exponent)
    }

    @Test
    fun aNumberOfBytesIsExact() {
        assertEquals(setOf(257), signing.search("257 bytes", false).map { it.node.length }.toSet())
        assertEquals(emptyList(), paths("7 bytes exponent"))
    }

    @Test
    fun maskedValuesAreNotSearched() {
        assertEquals(emptyList(), paths("測試用戶"))
        assertEquals(listOf("Certificate/tbsCertificate/subject/RDN commonName/attribute/commonName"), paths("測試用戶", revealed = true))
    }

    @Test
    fun anEmptyQueryKeepsEverything() {
        assertEquals(signing.elements.map { it.path }, paths("  "))
    }
}
