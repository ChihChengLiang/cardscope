package cardscope.cert

/** Names of the OIDs this app knows. Any other OID is shown as its numbers. */
object Oids {
    const val KEY_USAGE = "2.5.29.15"
    const val EXTENDED_KEY_USAGE = "2.5.29.37"

    private val names = mapOf(
        "1.2.840.113549.1.1.1" to "rsaEncryption",
        "1.2.840.113549.1.1.5" to "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" to "rsassaPss",
        "1.2.840.113549.1.1.11" to "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" to "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" to "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" to "ecPublicKey",
        "1.2.840.10045.3.1.7" to "prime256v1",
        "1.2.840.10045.4.3.2" to "ecdsaWithSHA256",
        "1.3.14.3.2.26" to "sha1",
        "2.16.840.1.101.3.4.2.1" to "sha256",
        "2.5.4.3" to "commonName",
        "2.5.4.4" to "surname",
        "2.5.4.5" to "serialNumber",
        "2.5.4.6" to "countryName",
        "2.5.4.7" to "localityName",
        "2.5.4.8" to "stateOrProvinceName",
        "2.5.4.10" to "organizationName",
        "2.5.4.11" to "organizationalUnitName",
        "2.5.4.42" to "givenName",
        "1.2.840.113549.1.9.1" to "emailAddress",
        "2.5.29.9" to "subjectDirectoryAttributes",
        "2.5.29.14" to "subjectKeyIdentifier",
        KEY_USAGE to "keyUsage",
        "2.5.29.17" to "subjectAltName",
        "2.5.29.18" to "issuerAltName",
        "2.5.29.19" to "basicConstraints",
        "2.5.29.31" to "cRLDistributionPoints",
        "2.5.29.32" to "certificatePolicies",
        "2.5.29.35" to "authorityKeyIdentifier",
        EXTENDED_KEY_USAGE to "extKeyUsage",
        "1.3.6.1.5.5.7.1.1" to "authorityInfoAccess",
        "1.3.6.1.5.5.7.3.2" to "clientAuth",
        "1.3.6.1.5.5.7.3.4" to "emailProtection",
        "1.3.6.1.5.5.7.48.1" to "ocsp",
        "1.3.6.1.5.5.7.48.2" to "caIssuers",
    )

    fun name(oid: String): String? = names[oid]

    fun decode(content: ByteArray): String {
        val arcs = ArrayList<Long>()
        var value = 0L
        var pending = false
        for (byte in content) {
            if (value > Long.MAX_VALUE shr 7) return "(invalid OID)"
            value = (value shl 7) or (byte.toLong() and 0x7F)
            pending = byte.toInt() and 0x80 != 0
            if (!pending) {
                if (arcs.isEmpty()) {
                    val first = minOf(value / 40, 2)
                    arcs.add(first)
                    arcs.add(value - first * 40)
                } else {
                    arcs.add(value)
                }
                value = 0
            }
        }
        return if (pending || arcs.isEmpty()) "(invalid OID)" else arcs.joinToString(".")
    }
}
