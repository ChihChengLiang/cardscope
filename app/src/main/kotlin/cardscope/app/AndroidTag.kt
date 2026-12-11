package cardscope.app

import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import cardscope.nfc.ReadOnlyCard
import cardscope.nfc.TapInfo
import cardscope.nfc.TappedTag

/** A tag from reader mode. The only place bytes go to a tag, and only for [ReadOnlyCard]. */
class AndroidTag(private val tag: Tag) : TappedTag {
    override val info: TapInfo
        get() {
            val details = ArrayList<Pair<String, String>>()
            fun add(name: String, bytes: ByteArray?) {
                if (bytes != null && bytes.isNotEmpty()) details.add(name to bytes.joinToString(" ") { "%02x".format(it) })
            }
            NfcA.get(tag)?.let {
                add("ATQA", it.atqa)
                details.add("SAK" to "%02x".format(it.sak.toInt()))
            }
            IsoDep.get(tag)?.let {
                // Android gives the historical bytes of the ATS, not the whole ATS.
                add("ATS historical bytes", it.historicalBytes)
                add("Higher layer response", it.hiLayerResponse)
            }
            NfcB.get(tag)?.let {
                add("ATQB application data", it.applicationData)
                add("ATQB protocol info", it.protocolInfo)
            }
            return TapInfo(tag.techList.map { it.substringAfterLast('.') }, details)
        }

    override fun <T> isoDep(use: (ReadOnlyCard) -> T): T? {
        val iso = IsoDep.get(tag) ?: return null
        iso.use {
            it.connect()
            it.timeout = 10_000
            return use(ReadOnlyCard { command -> it.transceive(command) })
        }
    }
}
