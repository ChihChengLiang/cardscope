package cardscope.cert

import java.util.Base64

/** The certificates in a DER file, or in the CERTIFICATE blocks of a PEM file. */
object CertificateFile {
    const val MAX_BYTES = 1 shl 20
    private val BLOCK = Regex("-----BEGIN (?:X509 )?CERTIFICATE-----([A-Za-z0-9+/=\\s]*)-----END (?:X509 )?CERTIFICATE-----")

    fun read(bytes: ByteArray): List<Certificate> {
        if (bytes.size > MAX_BYTES) throw Asn1Exception("file too large")
        // DER of a certificate starts with SEQUENCE (0x30); a PEM file is text.
        val blocks = BLOCK.findAll(bytes.toString(Charsets.ISO_8859_1)).toList()
        if (blocks.isEmpty()) return listOf(Certificate.parse(bytes))
        return blocks.map {
            val der = try {
                Base64.getMimeDecoder().decode(it.groupValues[1])
            } catch (e: IllegalArgumentException) {
                throw Asn1Exception("bad base64 in PEM")
            }
            Certificate.parse(der)
        }
    }
}
