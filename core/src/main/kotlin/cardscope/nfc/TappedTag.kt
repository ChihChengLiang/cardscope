package cardscope.nfc

/** What the tap itself returns, before any command: technology names and the activation bytes. */
class TapInfo(val technologies: List<String>, val details: List<Pair<String, String>>)

/**
 * A tag held to the phone, as a reading feature sees it. A feature gets read-only handles, never the
 * phone's raw tag: a feature that reads another kind of tag adds a read-only handle here.
 */
interface TappedTag {
    val info: TapInfo

    /** Runs [use] with the card, or returns null when the tag is not an ISO-DEP card. */
    fun <T> isoDep(use: (ReadOnlyCard) -> T): T?
}
