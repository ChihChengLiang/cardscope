package cardscope.cert

import java.io.ByteArrayOutputStream
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

/** Builds a fake certificate from a fixture template and nothing else, with filler where values are hidden. */
object FixtureBuilder {
    fun build(template: String): ByteArray {
        val t = Json(template).value() as Map<*, *>
        return Builder((t["validityYears"] as Int?) ?: 1).element(t["root"] as Map<*, *>)
    }

    private class Builder(private val years: Int) {
        private var dates = 0

        fun element(e: Map<*, *>): ByteArray {
            val children = e["children"] as List<*>?
            val content = when {
                children != null -> {
                    val inside = children.fold(ByteArray(0)) { all, c -> all + element(c as Map<*, *>) }
                    // A bit string that wraps DER has its count of unused bits in front.
                    e["unusedBits"]?.let { byteArrayOf((it as Int).toByte()) + inside } ?: inside
                }
                "hex" in e -> (e["hex"] as String).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                else -> filler(e)
            }
            check(content.size == e["length"]) { "${e["name"]}: ${content.size} bytes, not ${e["length"]}" }
            return header(e, content.size) + content
        }

        private fun header(e: Map<*, *>, length: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val tag = e["tag"] as Int
            val first = (listOf("universal", "application", "context", "private").indexOf(e["class"]) shl 6) or
                (if (e["constructed"] as Boolean) 0x20 else 0)
            if (tag < 31) {
                out.write(first or tag)
            } else {
                out.write(first or 31)
                var shift = 28
                while (tag ushr shift == 0) shift -= 7
                while (shift >= 0) {
                    out.write(((tag ushr shift) and 0x7F) or if (shift > 0) 0x80 else 0)
                    shift -= 7
                }
            }
            val lengthBytes = (e["headerLength"] as Int) - out.size()
            if (lengthBytes == 1) {
                out.write(length)
            } else {
                out.write(0x80 or (lengthBytes - 1))
                for (i in lengthBytes - 2 downTo 0) out.write((length ushr (8 * i)) and 0xFF)
            }
            return out.toByteArray()
        }

        private fun filler(e: Map<*, *>): ByteArray {
            val length = e["length"] as Int
            val hidden = e["hidden"] as Map<*, *>? ?: return ByteArray(0)
            val tag = e["tag"] as Int
            (e["modulusBits"] as Int?)?.let { bits ->
                val used = (bits + 7) / 8
                val modulus = ByteArray(length)
                modulus.fill(0x5B, length - used)
                modulus[length - used] = (1 shl ((bits - 1) % 8)).toByte()
                modulus[length - 1] = 1
                return modulus
            }
            if ("time" in hidden) {
                val from = LocalDateTime.of(2001, 1, 1, 0, 0)
                val at = if (dates++ % 2 == 0) from else from.plusYears(years.toLong())
                val pattern = if (hidden["time"] == "UTCTime") "yyMMddHHmmss'Z'" else "yyyyMMddHHmmss'Z'"
                return at.format(DateTimeFormatter.ofPattern(pattern)).toByteArray()
            }
            if ("characters" in hidden) {
                val charset = when {
                    e["class"] != "universal" -> Charsets.US_ASCII
                    tag == 12 -> Charsets.UTF_8
                    tag == 20 -> Charsets.ISO_8859_1
                    tag == 28 -> Charsets.UTF_32BE
                    tag == 30 -> Charsets.UTF_16BE
                    else -> Charsets.US_ASCII
                }
                val classes = (hidden["classes"] as List<*>).map { it as String }
                return text(classes, hidden["characters"] as Int, length, charset).toByteArray(charset)
            }
            val unused = e["unusedBits"] as Int?
            return if (unused != null) {
                ByteArray(length).also { it[0] = unused.toByte() }
            } else {
                // An implicitly tagged value without a character count was not text: the filler must not be either.
                val byte = if (e["class"] == "universal") 0x41 else 0x81
                ByteArray(length) { byte.toByte() }
            }
        }

        /** [count] characters taking [bytes] bytes, with every one of [classes] among them. */
        private fun text(classes: List<String>, count: Int, bytes: Int, charset: java.nio.charset.Charset): String {
            val samples = mapOf(
                "digits" to listOf("1"),
                "latin" to listOf("a"),
                "cjk" to listOf("中", "𠀋"),
                // One to four bytes in UTF-8.
                "other" to listOf("-", "é", "－", "😀"),
            )
            val choices = classes.flatMap { c ->
                samples.getValue(c).filter { charset.newEncoder().canEncode(it) }.map { classes.indexOf(c) to it }
            }
            val failed = HashSet<Triple<Int, Int, Int>>()
            fun search(left: Int, room: Int, missing: Int): String? {
                if (left == 0) return if (room == 0 && missing == 0) "" else null
                val state = Triple(left, room, missing)
                if (state in failed) return null
                for ((i, s) in choices) {
                    val size = s.toByteArray(charset).size
                    if (size <= room) search(left - 1, room - size, missing and (1 shl i).inv())?.let { return s + it }
                }
                failed.add(state)
                return null
            }
            return search(count, bytes, (1 shl classes.size) - 1) ?: error("no $count characters of $classes take $bytes bytes")
        }
    }
}

/** Enough JSON for a template: objects, arrays, strings, whole numbers and booleans. */
class Json(private val s: String) {
    private var p = 0

    fun value(): Any {
        skip()
        return when (s[p]) {
            '{' -> LinkedHashMap<String, Any>().also { map ->
                items('}') {
                    val key = value() as String
                    skip()
                    check(s[p++] == ':')
                    map[key] = value()
                }
            }
            '[' -> ArrayList<Any>().also { list -> items(']') { list.add(value()) } }
            '"' -> string()
            't' -> true.also { p += 4 }
            'f' -> false.also { p += 5 }
            else -> {
                val from = p
                while (s[p] == '-' || s[p].isDigit()) p++
                s.substring(from, p).toInt()
            }
        }
    }

    private fun items(end: Char, item: () -> Unit) {
        p++
        skip()
        while (s[p] != end) {
            item()
            skip()
            if (s[p] == ',') p++ else check(s[p] == end)
            skip()
        }
        p++
    }

    private fun string(): String = buildString {
        p++
        while (s[p] != '"') {
            if (s[p] == '\\') {
                p++
                if (s[p] == 'u') {
                    append(s.substring(p + 1, p + 5).toInt(16).toChar())
                    p += 4
                } else {
                    append(s[p])
                }
            } else {
                append(s[p])
            }
            p++
        }
        p++
    }

    private fun skip() {
        while (p < s.length && s[p].isWhitespace()) p++
    }
}
