package cardscope.cards

import cardscope.nfc.ReadOnlyCard
import cardscope.nfc.TappedTag
import cardscope.nfc.TapInfo

/** One kind of card: the application it answers to, and how its certificates are listed and read. */
interface CardProfile {
    val name: String

    /** Selects the profile's application. False when the card does not have it. */
    fun select(card: ReadOnlyCard): Boolean

    /** The certificates (DER) in the card's order. Only after [select] returned true. */
    fun readCertificates(card: ReadOnlyCard): List<ByteArray>
}

/** The cards the certificate viewer knows. Add a profile here. */
val profiles: List<CardProfile> = listOf(Moica)

sealed interface CardReading {
    class Certificates(val profile: String, val certificates: List<ByteArray>) : CardReading

    /** No profile matches: only what the tap returned. */
    class Unknown(val info: TapInfo) : CardReading
}

fun readCard(tag: TappedTag, known: List<CardProfile> = profiles): CardReading =
    tag.isoDep { card ->
        known.firstOrNull { it.select(card) }
            ?.let { CardReading.Certificates(it.name, it.readCertificates(card)) }
    } ?: CardReading.Unknown(tag.info)
