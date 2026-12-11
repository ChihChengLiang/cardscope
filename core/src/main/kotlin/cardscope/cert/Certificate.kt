package cardscope.cert

/**
 * An element with what it is in a certificate. [clear] says that its value shows without being revealed.
 * [encapsulated] says that the element sits inside a string, where `openssl asn1parse` does not look by itself.
 */
class Element(
    val node: Node,
    val name: String,
    val path: String,
    val depth: Int,
    val clear: Boolean,
    val encapsulated: Boolean,
    val children: List<Element>,
) {
    /** This element and everything under it, in order. */
    fun walk(): Sequence<Element> = sequence {
        yield(this@Element)
        for (child in children) yieldAll(child.walk())
    }
}

/**
 * A certificate, or any other DER: bytes that do not have the shape of an X.509 certificate get no
 * field names and everything in them is masked.
 */
class Certificate private constructor(val der: ByteArray, val root: Element, val isX509: Boolean) {
    val elements: List<Element> = root.walk().toList()

    fun find(path: String): Element? = elements.firstOrNull { it.path == path }

    /** The key usage names, or null without the extension. */
    val keyUsage: List<String>?
        get() = elements.firstOrNull { it.name == "keyUsageBits" }?.let { keyUsageNames(it.node.content(der)) }

    /** A title that holds nothing personal. */
    val title: String
        get() = if (!isX509) "Not an X.509 certificate" else keyUsage?.joinToString(", ") ?: "Certificate"

    /** Which bytes show without being revealed: the tags and lengths, and the values of clear primitive elements. */
    private val clearBytes: BooleanArray = BooleanArray(der.size).also { mask ->
        for (e in elements) {
            val n = e.node
            mask.fill(true, n.offset, n.contentOffset)
            if (e.children.isEmpty() && e.clear) mask.fill(true, n.contentOffset, n.end)
            // The count of unused bits in front of what a BIT STRING encapsulates.
            if (n.isUniversal(3) && e.children.isNotEmpty()) mask[n.contentOffset] = true
        }
    }

    /** The element's bytes in hex, 16 to a line with the offset in front; masked bytes are `··`. */
    fun hex(element: Element, revealed: Boolean): String =
        (element.node.offset until element.node.end).chunked(16).joinToString("\n") { line ->
            "%5d  ".format(line.first()) + line.joinToString(" ") { if (revealed || clearBytes[it]) "%02x".format(der[it]) else "··" }
        }

    /** The value as text, or null for an element with children, or masked. */
    fun value(element: Element, revealed: Boolean): String? {
        if (element.children.isNotEmpty()) return null
        if (!element.clear && !revealed) return null
        val n = element.node
        if (n.constructed) return ""
        val c = n.content(der)
        if (element.name == "keyUsageBits") return keyUsageNames(c).joinToString(", ")
        if (n.tagClass != 0) return printableOrHex(c)
        return when (n.tagNumber) {
            1 -> if (c.any { it != 0.toByte() }) "TRUE" else "FALSE"
            2, 10 -> if (c.size in 1..4) "${c.fold(0L) { a, x -> (a shl 8) or (x.toLong() and 0xFF) }} (0x${hexString(c)})" else hexString(c)
            5 -> ""
            6 -> Oids.decode(c).let { oid -> Oids.name(oid)?.let { "$it ($oid)" } ?: oid }
            12 -> escape(c.toString(Charsets.UTF_8))
            18, 19, 22, 23, 24, 26 -> escape(c.toString(Charsets.US_ASCII))
            20 -> escape(c.toString(Charsets.ISO_8859_1))
            28 -> escape(c.toString(Charsets.UTF_32BE))
            30 -> escape(c.toString(Charsets.UTF_16BE))
            else -> hexString(c)
        }
    }

    companion object {
        fun parse(der: ByteArray): Certificate {
            val node = Asn1.read(der)
            if (node.end != der.size) throw Asn1Exception("${der.size - node.end} bytes follow the first element")
            val x509 = X509Shape.of(der, node)
            return Certificate(der.copyOf(), x509 ?: generic(node, "element", "element", 0), x509 != null)
        }

        private fun generic(n: Node, name: String, path: String, depth: Int): Element =
            Element(
                n, name, path, depth, n.isUniversal(6), false,
                n.children.mapIndexed { i, c -> generic(c, "element", "$path/$i", depth + 1) },
            )

        private fun hexString(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

        /** No control or direction characters: a certificate's text must not rearrange the screen or a report. */
        private fun escape(s: String) = buildString {
            for (ch in s) {
                if (ch.isISOControl() || ch.category == CharCategory.FORMAT) append("\\u%04x".format(ch.code)) else append(ch)
            }
        }

        private fun printableOrHex(c: ByteArray) =
            if (c.isNotEmpty() && c.all { it in 0x20..0x7E }) c.toString(Charsets.US_ASCII) else hexString(c)

        private val KEY_USAGES = listOf(
            "digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement",
            "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly",
        )

        private fun keyUsageNames(content: ByteArray): List<String> =
            KEY_USAGES.filterIndexed { i, _ ->
                val byte = 1 + i / 8
                byte < content.size && content[byte].toInt() and (0x80 shr (i % 8)) != 0
            }
    }
}
