package cardscope.cards

import cardscope.cert.resource
import cardscope.nfc.ReadOnlyCard
import cardscope.nfc.TapInfo
import cardscope.nfc.TappedTag
import cardscope.nfc.Transceiver
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

private fun tlv(tag: Int, vararg content: ByteArray): ByteArray {
    val body = content.fold(ByteArray(0)) { a, b -> a + b }
    val length = when {
        body.size < 128 -> byteArrayOf(body.size.toByte())
        else -> byteArrayOf(0x82.toByte(), (body.size shr 8).toByte(), body.size.toByte())
    }
    return byteArrayOf(tag.toByte()) + length + body
}

private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

/** A made-up card with the MOICA layout: an application, DF 5030, a certificate directory and two files. */
private class FakeCard(files: Map<Int, ByteArray>) : Transceiver {
    private val files = files + (0x5030 to ByteArray(0))
    private var selected = ByteArray(0)
    val commands = ArrayList<ByteArray>()

    override fun transceive(command: ByteArray): ByteArray {
        commands.add(command.copyOf())
        val ok = hex("9000")
        return when (command[1]) {
            0xA4.toByte() ->
                if (command[2] == 4.toByte()) {
                    ok
                } else {
                    val fid = ((command[5].toInt() and 0xFF) shl 8) or (command[6].toInt() and 0xFF)
                    files[fid]?.let { selected = it; ok } ?: hex("6a82")
                }
            0xB0.toByte() -> {
                val offset = ((command[2].toInt() and 0xFF) shl 8) or (command[3].toInt() and 0xFF)
                val want = (command[4].toInt() and 0xFF).let { if (it == 0) 256 else it }
                if (offset >= selected.size) hex("6b00") else selected.copyOfRange(offset, minOf(selected.size, offset + want)) + ok
            }
            else -> hex("6d00")
        }
    }
}

private class FakeTag(private val card: Transceiver?) : TappedTag {
    override val info = TapInfo(listOf("IsoDep"), listOf("ATS historical bytes" to "00"))

    override fun <T> isoDep(use: (ReadOnlyCard) -> T): T? = card?.let { use(ReadOnlyCard(it)) }
}

class MoicaTest {
    private val signing = resource("signing.der")
    private val encryption = resource("encryption.der")

    private fun record(label: String, path: String) = tlv(
        0x30,
        tlv(0x30, tlv(0x0C, label.toByteArray())),
        tlv(0x30, tlv(0x04, byteArrayOf(1))),
        tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0x04, hex(path)), tlv(0x02, byteArrayOf(0)), tlv(0x80, byteArrayOf((4096 shr 8).toByte(), 0))))),
    )

    @Test
    fun readsTheCertificatesWithoutAPin() {
        val directory = record("one", "3f0050304201") + record("two", "4202")
        val card = FakeCard(
            mapOf(
                0x4104 to directory + ByteArray(300),
                // Padding after the certificate, as in a file of a fixed size.
                0x4201 to signing + ByteArray(100),
                0x4202 to encryption,
            ),
        )
        val reading = assertIs<CardReading.Certificates>(readCard(FakeTag(card)))
        assertEquals(2, reading.certificates.size)
        assertContentEquals(signing, reading.certificates[0])
        assertContentEquals(encryption, reading.certificates[1])
        // SELECT and READ BINARY only: no VERIFY, nothing that writes or signs.
        assertTrue(card.commands.all { it[0] == 0.toByte() && (it[1] == 0xA4.toByte() || it[1] == 0xB0.toByte()) })
    }

    @Test
    fun anUnknownCardGetsTheProfilesSelectAndNothingElse() {
        val commands = ArrayList<ByteArray>()
        val reading = readCard(FakeTag { commands.add(it); hex("6a82") })
        assertIs<CardReading.Unknown>(reading)
        assertEquals(profiles.size, commands.size)
        assertEquals(listOf("IsoDep"), reading.info.technologies)
    }

    @Test
    fun aTagThatIsNotAnIsoDepCardIsUnknown() {
        assertIs<CardReading.Unknown>(readCard(FakeTag(null)))
    }
}
