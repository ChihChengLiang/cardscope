package cardscope.nfc

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The allowlist only holds while nothing in the app talks to a tag by another way. Gradle runs this in core/. */
class ReadOnlyTest {
    private val sources = File("../app/src").walk().filter { it.extension == "kt" }.toList()

    @Test
    fun bytesReachATagInOnePlace() {
        assertTrue(sources.isNotEmpty())
        val calls = sources.flatMap { file -> Regex("""\btransceive\(""").findAll(file.readText()).map { file.name }.toList() }
        assertEquals(listOf("AndroidTag.kt"), calls)
    }

    @Test
    fun nothingWritesToATag() {
        val writers = Regex("""NdefFormatable|MifareClassic|MifareUltralight|writeNdef|makeReadOnly|writeBlock|writePage""")
        assertEquals(emptyList(), sources.filter { writers.containsMatchIn(it.readText()) }.map { it.name })
    }
}
