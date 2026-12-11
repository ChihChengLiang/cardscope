// The application and file identifiers and how the PKCS#15 certificate directory is read are adapted from
// GpkiCard.kt of mctea01/my-Bonds-fork-android (Apache-2.0), commit a8696253:
// https://github.com/mctea01/my-Bonds-fork-android/blob/a8696253a4c4be6c88a3618fded4c716b13f72fa/core/src/commonMain/kotlin/diw/wallet/core/document/card/GpkiCard.kt
// See NOTICE.
package cardscope.cards

import cardscope.cert.Asn1
import cardscope.cert.Node
import cardscope.nfc.ReadOnlyCard
import java.io.IOException

/** The Taiwan citizen certificate (自然人憑證), second generation. Certificates are read without the PIN. */
object Moica : CardProfile {
    override val name = "MOICA 自然人憑證 (G2)"

    private val AID = "A0000002830000062201696400010101".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private const val CARD_DF = 0x5030
    private const val CERTIFICATE_DIRECTORY = 0x4104
    private const val CHUNK = 0xC8

    override fun select(card: ReadOnlyCard) = card.selectApplication(AID)

    override fun readCertificates(card: ReadOnlyCard): List<ByteArray> {
        val directory = readDirectory(card)
        return records(directory).mapNotNull { certificatePath(directory, it) }.mapNotNull { entry ->
            selectPath(card, entry.path)
            firstElement(readRange(card, entry.index, if (entry.length > 0) entry.length else 4096))
        }
    }

    private class Entry(val path: ByteArray, val index: Int, val length: Int)

    private fun fail(what: String): Nothing = throw IOException(what)

    private fun readDirectory(card: ReadOnlyCard): ByteArray {
        if (!card.selectFile(CARD_DF) || !card.selectFile(CERTIFICATE_DIRECTORY)) fail("no certificate directory")
        var out = ByteArray(0)
        while (out.size < 16 * 1024) {
            val got = card.readBinary(out.size, CHUNK) ?: break
            if (got.isEmpty()) break
            out += got
            if (got.size < CHUNK || isPadded(out)) break
        }
        return out
    }

    /** The directory's records end where the padding (00 or FF) begins. */
    private fun isPadded(b: ByteArray): Boolean {
        var off = 0
        while (off < b.size) {
            if (b[off] == 0.toByte() || b[off] == 0xFF.toByte()) return true
            off = (Asn1.readOrNull(b, off) ?: return false).end
        }
        return false
    }

    private fun records(b: ByteArray): List<Node> {
        val out = ArrayList<Node>()
        var off = 0
        while (off < b.size && b[off] != 0.toByte() && b[off] != 0xFF.toByte()) {
            val node = Asn1.readOrNull(b, off) ?: break
            if (node.isSequence) out.add(node)
            off = node.end
        }
        return out
    }

    /** Record → typeAttributes `[1]` → SEQUENCE → path SEQUENCE { OCTET STRING, INTEGER index?, [0] length? }. */
    private fun certificatePath(b: ByteArray, record: Node): Entry? {
        var node = record.children.getOrNull(2)?.children?.firstOrNull()?.children?.firstOrNull() ?: return null
        while (node.children.firstOrNull()?.isSequence == true) node = node.children.first()
        val first = node.children.firstOrNull() ?: return null
        if (!node.isSequence || !first.isUniversal(4) || first.length == 0) return null
        var index = 0
        var length = 0
        for (e in node.children.drop(1)) when {
            e.isUniversal(2) -> index = number(b, e)
            e.isContext(0) -> length = number(b, e)
        }
        return Entry(first.content(b), index, length)
    }

    private fun number(b: ByteArray, node: Node) = node.content(b).takeLast(2).fold(0) { a, x -> (a shl 8) or (x.toInt() and 0xFF) }

    private fun selectPath(card: ReadOnlyCard, path: ByteArray) {
        if (!select(card)) fail("application gone")
        var i = 0
        if (path.size >= 2 && path[0] == 0x3F.toByte() && path[1] == 0x00.toByte()) {
            i = 2
        } else if (path.size <= 2 && !card.selectFile(CARD_DF)) {
            fail("no card directory")
        }
        while (i + 1 < path.size) {
            val fid = ((path[i].toInt() and 0xFF) shl 8) or (path[i + 1].toInt() and 0xFF)
            // 7FFF stands for the application itself.
            val selected = if (fid == 0x7FFF) select(card) else card.selectFile(fid)
            if (!selected) fail("certificate file not found")
            i += 2
        }
    }

    private fun readRange(card: ReadOnlyCard, offset: Int, length: Int): ByteArray {
        var out = ByteArray(0)
        while (out.size < length && offset + out.size <= 0x7FFF) {
            val want = minOf(CHUNK, length - out.size)
            val got = card.readBinary(offset + out.size, want) ?: break
            out += got
            if (got.size < want) break
        }
        return out
    }

    /** The file may be longer than the certificate in it. */
    private fun firstElement(b: ByteArray): ByteArray? = Asn1.readOrNull(b, 0)?.takeIf { it.isSequence }?.let { b.copyOf(it.end) }
}
