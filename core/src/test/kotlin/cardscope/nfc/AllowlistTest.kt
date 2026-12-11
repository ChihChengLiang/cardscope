package cardscope.nfc

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

private fun bytes(hex: String) = hex.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

class AllowlistTest {
    @Test
    fun letsReadCommandsThrough() {
        listOf("00 A4 04 0C 02 50 30 00", "00 A4 00 04 02 41 04", "00 B0 00 00 C8", "00 C0 00 00 10", "00 CA 00 E0 00")
            .forEach { Allowlist.check(bytes(it)) }
    }

    @Test
    fun refusesEverythingElse() {
        listOf(
            "00 20 00 01 08 31 32 33 34 35 36 37 38", // VERIFY (a PIN)
            "00 24 00 01 02 31 32", // CHANGE REFERENCE DATA
            "00 2C 00 01 00", // RESET RETRY COUNTER
            "00 D6 00 00 01 00", // UPDATE BINARY
            "00 D0 00 00 01 00", // WRITE BINARY
            "00 E4 00 00 00", // DELETE FILE
            "00 88 00 00 01 00", // INTERNAL AUTHENTICATE
            "00 82 03 00 01 00", // EXTERNAL AUTHENTICATE
            "00 2A 9E 9A 01 00", // PERFORM SECURITY OPERATION
            "80 EA 82 00 01 00", // the MOICA card's signing command
            "0C A4 00 04 02 50 30", // secure messaging
            "80 CA 00 45 00", // proprietary class
            "00 B0 00 00 02 31 32", // read with data
            "00 A4 04 0C 05 50 30", // wrong Lc
            "00 B0 00", // short
        ).forEach { assertFailsWith<RefusedCommand>(it) { Allowlist.check(bytes(it)) } }
    }

    @Test
    fun followsGetResponseAndWrongLength() {
        val sent = ArrayList<ByteArray>()
        val answers = ArrayDeque(listOf(bytes("6C 02"), bytes("61 02"), bytes("AA BB 90 00")))
        val card = ReadOnlyCard { sent.add(it); answers.removeFirst() }
        assertContentEquals(bytes("AA BB"), card.readBinary(0, 200))
        assertEquals(3, sent.size)
        assertContentEquals(bytes("00 C0 00 00 02"), sent[2])
    }

    @Test
    fun retriesAShorterReadAfter6987() {
        val answers = ArrayDeque(listOf(bytes("69 87"), bytes("01 90 00")))
        val sent = ArrayList<ByteArray>()
        ReadOnlyCard { sent.add(it); answers.removeFirst() }.readBinary(0, 200)
        assertEquals(16, sent[1][4].toInt())
    }
}
