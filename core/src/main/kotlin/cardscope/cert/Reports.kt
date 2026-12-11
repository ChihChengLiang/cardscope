package cardscope.cert

private const val MASK = "•••"

/** One element on one line: offset, depth, header and content length as `openssl asn1parse` counts them. */
fun Certificate.line(element: Element, revealed: Boolean): String {
    val n = element.node
    val value = when {
        element.children.isNotEmpty() -> ""
        else -> value(element, revealed)?.let { if (it.isEmpty()) "" else " = $it" } ?: " = $MASK"
    }
    return "%5d d=%-2d hl=%d l=%4d  %02X %s  %s%s".format(
        n.offset, element.depth, n.headerLength, n.length, n.identifier, n.typeName, element.name, value,
    )
}

/** The structure with personal values masked. It never takes revealed values: this is what is safe to paste. */
fun Certificate.maskedReport(): String = buildString {
    appendLine("cardscope structure report (masked)")
    appendLine(if (isX509) "X.509 certificate, ${der.size} bytes, $title" else "DER, ${der.size} bytes, not an X.509 certificate")
    appendLine()
    for (e in elements) appendLine("  ".repeat(e.depth) + line(e, false).trimStart() + if (e.encapsulated) "  (encapsulated)" else "")
    if (isX509) {
        appendLine()
        append(circuitTable())
    }
}

private val CIRCUIT_FIELDS = listOf(
    "tbsCertificate" to "Certificate/tbsCertificate",
    "serialNumber" to "Certificate/tbsCertificate/serialNumber",
    "issuer" to "Certificate/tbsCertificate/issuer",
    "notBefore" to "Certificate/tbsCertificate/validity/notBefore",
    "notAfter" to "Certificate/tbsCertificate/validity/notAfter",
    "subject" to "Certificate/tbsCertificate/subject",
    "publicKeyInfo" to "Certificate/tbsCertificate/subjectPublicKeyInfo",
    "modulus" to "Certificate/tbsCertificate/subjectPublicKeyInfo/subjectPublicKey/RSAPublicKey/modulus",
    "keyUsage" to "Certificate/tbsCertificate/extensions/list/keyUsage/extnValue/keyUsageBits",
    "signatureValue" to "Certificate/signatureValue",
)

/** Where the parts a circuit reads start: offsets and lengths only, no values. */
fun Certificate.circuitTable(): String = buildString {
    appendLine("%-15s %7s %3s %8s %6s %6s".format("field", "offset", "hl", "content", "l", "end"))
    for ((label, path) in CIRCUIT_FIELDS) {
        val n = find(path)?.node
        if (n == null) {
            appendLine("%-15s %s".format(label, "not found"))
        } else {
            appendLine("%-15s %7d %3d %8d %6d %6d".format(label, n.offset, n.headerLength, n.contentOffset, n.length, n.end))
        }
    }
}

/** Two certificates field by field: where each field is and whether its bytes are the same. No values. */
fun compare(a: Certificate, b: Certificate): String = buildString {
    appendLine("A: ${a.der.size} bytes, ${a.title}")
    appendLine("B: ${b.der.size} bytes, ${b.title}")
    appendLine("per field: offset+length (header and content)")
    appendLine()
    val left = a.elements.associateBy { it.path }
    val right = b.elements.associateBy { it.path }
    for (path in LinkedHashSet(left.keys + right.keys)) {
        val x = left[path]
        val y = right[path]
        fun place(e: Element?) = e?.let { "${it.node.offset}+${it.node.end - it.node.offset}" } ?: "-"
        val verdict = when {
            x == null -> "only B"
            y == null -> "only A"
            // A field with children is described by its children.
            x.children.isNotEmpty() || y.children.isNotEmpty() -> ""
            x.node.identifier != y.node.identifier -> "type differs"
            x.node.content(a.der).contentEquals(y.node.content(b.der)) -> "same"
            else -> "differs"
        }
        appendLine(path.removePrefix("Certificate/"))
        appendLine("    A ${place(x)}  B ${place(y)}  $verdict")
    }
}
