package cardscope.cert

/** One DER element. [offset] is where its tag starts, counted from the start of the parsed bytes. */
class Node(
    val offset: Int,
    val headerLength: Int,
    val length: Int,
    val tagClass: Int,
    val constructed: Boolean,
    val tagNumber: Int,
    val children: List<Node>,
) {
    val contentOffset get() = offset + headerLength
    val end get() = contentOffset + length

    fun content(bytes: ByteArray): ByteArray = bytes.copyOfRange(contentOffset, end)

    fun isUniversal(number: Int) = tagClass == 0 && tagNumber == number

    fun isContext(number: Int) = tagClass == 2 && tagNumber == number

    val isSequence get() = isUniversal(16) && constructed

    /** The first byte of the tag, which is the whole tag for tag numbers below 31. */
    val identifier get() = (tagClass shl 6) or (if (constructed) 0x20 else 0) or minOf(tagNumber, 31)

    val typeName: String
        get() = when (tagClass) {
            0 -> UNIVERSAL[tagNumber] ?: "UNIVERSAL $tagNumber"
            1 -> "APPLICATION $tagNumber"
            2 -> "[$tagNumber]"
            else -> "PRIVATE $tagNumber"
        }

    private companion object {
        val UNIVERSAL = mapOf(
            1 to "BOOLEAN", 2 to "INTEGER", 3 to "BIT STRING", 4 to "OCTET STRING", 5 to "NULL", 6 to "OBJECT",
            10 to "ENUMERATED", 12 to "UTF8String", 16 to "SEQUENCE", 17 to "SET", 18 to "NumericString",
            19 to "PrintableString", 20 to "T61String", 22 to "IA5String", 23 to "UTCTime", 24 to "GeneralizedTime",
            26 to "VisibleString", 28 to "UniversalString", 30 to "BMPString",
        )
    }
}

class Asn1Exception(message: String) : Exception(message)

/** Strict reading of DER: definite lengths only, and every child inside its parent. */
object Asn1 {
    private const val MAX_DEPTH = 32

    /** The element that starts at [offset] and ends at or before [end]. */
    fun read(bytes: ByteArray, offset: Int = 0, end: Int = bytes.size): Node = read(bytes, offset, end, 0)

    fun readOrNull(bytes: ByteArray, offset: Int = 0, end: Int = bytes.size): Node? =
        try {
            read(bytes, offset, end)
        } catch (e: Asn1Exception) {
            null
        }

    private fun read(b: ByteArray, offset: Int, end: Int, depth: Int): Node {
        var p = offset
        fun next(): Int = if (p < end) b[p++].toInt() and 0xFF else throw Asn1Exception("element cut short at offset $offset")
        val first = next()
        var number = first and 0x1F
        if (number == 0x1F) {
            number = 0
            do {
                if (number > 0xFFFFFF) throw Asn1Exception("tag too large at offset $offset")
                val x = next()
                number = (number shl 7) or (x and 0x7F)
            } while (x and 0x80 != 0)
        }
        var length = next()
        if (length and 0x80 != 0) {
            val n = length and 0x7F
            if (n == 0 || n > 3) throw Asn1Exception("unsupported length at offset $offset")
            length = 0
            repeat(n) { length = (length shl 8) or next() }
        }
        if (length > end - p) throw Asn1Exception("length runs past the end at offset $offset")
        val constructed = first and 0x20 != 0
        val children = ArrayList<Node>()
        if (constructed) {
            if (depth >= MAX_DEPTH) throw Asn1Exception("nested too deeply")
            var c = p
            while (c < p + length) {
                val child = read(b, c, p + length, depth + 1)
                children.add(child)
                c = child.end
            }
        }
        return Node(offset, p - offset, length, first shr 6, constructed, number, children)
    }
}
