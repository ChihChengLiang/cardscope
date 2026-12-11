// The status word handling and the 6987 retry of READ BINARY are adapted from GpkiCard.kt of
// mctea01/my-Bonds-fork-android (Apache-2.0), commit a8696253. See NOTICE.
package cardscope.nfc

import java.io.IOException

/** Sends one command APDU and returns the whole answer, data and status word. Throws [IOException] when the card left. */
fun interface Transceiver {
    fun transceive(command: ByteArray): ByteArray
}

/** A command that is not on the allowlist. It was not sent. */
class RefusedCommand(message: String) : RuntimeException(message)

/**
 * The commands this app can send to a card, and the only place a command is sent from.
 * A reading feature that needs another read command adds it here, with its test.
 */
object Allowlist {
    private const val SELECT = 0xA4
    private const val READ_BINARY = 0xB0
    private const val GET_RESPONSE = 0xC0
    private const val GET_DATA = 0xCA

    fun check(command: ByteArray) {
        fun refuse(why: String): Nothing = throw RefusedCommand(why)
        if (command.size < 4) refuse("short command")
        val cla = command[0].toInt() and 0xFF
        val ins = command[1].toInt() and 0xFF
        val p1 = command[2].toInt() and 0xFF
        val p2 = command[3].toInt() and 0xFF
        // Only the plain inter-industry class: no secure messaging, no proprietary commands.
        if (cla != 0x00) refuse("class %02X".format(cla))
        // 4 bytes, or 5 with Le, or a data field of Lc bytes with or without Le.
        val dataLength = if (command.size <= 5) 0 else command[4].toInt() and 0xFF
        if (command.size > 5 && (dataLength == 0 || command.size !in setOf(5 + dataLength, 6 + dataLength))) refuse("malformed command")
        when (ins) {
            // By file identifier or by application name.
            SELECT -> if (p1 !in setOf(0x00, 0x04) || p2 !in setOf(0x00, 0x04, 0x0C) || dataLength > 16) refuse("SELECT %02X %02X".format(p1, p2))
            READ_BINARY, GET_DATA -> if (dataLength != 0) refuse("read command with data")
            GET_RESPONSE -> if (dataLength != 0 || p1 != 0 || p2 != 0) refuse("GET RESPONSE")
            else -> refuse("instruction %02X".format(ins))
        }
    }
}

class Response(val sw: Int, val data: ByteArray) {
    val ok: Boolean get() = sw == 0x9000

    /** Done, or done with a warning. */
    val accepted: Boolean get() = ok || sw and 0xFF00 == 0x6200
}

/** A smart card that can only be read. Every command passes [Allowlist]. */
class ReadOnlyCard(private val transceiver: Transceiver) {
    fun selectApplication(aid: ByteArray): Boolean = transmit(0xA4, 0x04, 0x0C, aid, 256).accepted

    fun selectFile(fid: Int): Boolean =
        transmit(0xA4, 0x00, 0x04, byteArrayOf((fid shr 8).toByte(), fid.toByte()), 256).accepted

    /** Up to [want] bytes of the selected file from [offset], or null when the card does not give them. */
    fun readBinary(offset: Int, want: Int): ByteArray? {
        require(offset in 0..0x7FFF && want in 1..256)
        var w = want
        while (true) {
            val r = transmit(0xB0, offset shr 8, offset and 0xFF, ByteArray(0), w)
            // Some cards refuse a long read of some files.
            if (r.sw == 0x6987 && w > 16) {
                w = 16
                continue
            }
            return if (r.accepted) r.data else null
        }
    }

    fun getData(p1: Int, p2: Int): Response = transmit(0xCA, p1, p2, ByteArray(0), 256)

    /** A short command; [le] 256 is sent as 00. Follows 61XX with GET RESPONSE and 6CXX by sending again. */
    private fun transmit(ins: Int, p1: Int, p2: Int, data: ByteArray, le: Int): Response {
        var r = send(apdu(ins, p1, p2, data, le))
        if (r.sw shr 8 == 0x6C) r = send(apdu(ins, p1, p2, data, available(r.sw)))
        var rounds = 0
        while (r.sw shr 8 == 0x61 && rounds++ < 32) {
            val next = send(apdu(0xC0, 0, 0, ByteArray(0), available(r.sw)))
            r = Response(next.sw, r.data + next.data)
        }
        return r
    }

    private fun available(sw: Int) = (sw and 0xFF).let { if (it == 0) 256 else it }

    private fun apdu(ins: Int, p1: Int, p2: Int, data: ByteArray, le: Int): ByteArray {
        val head = byteArrayOf(0, ins.toByte(), p1.toByte(), p2.toByte())
        val lc = if (data.isEmpty()) ByteArray(0) else byteArrayOf(data.size.toByte())
        return head + lc + data + byteArrayOf(if (le == 256) 0 else le.toByte())
    }

    private fun send(command: ByteArray): Response {
        Allowlist.check(command)
        val answer = transceiver.transceive(command)
        if (answer.size < 2) throw IOException("no status word")
        val sw = ((answer[answer.size - 2].toInt() and 0xFF) shl 8) or (answer.last().toInt() and 0xFF)
        return Response(sw, answer.copyOf(answer.size - 2))
    }
}
