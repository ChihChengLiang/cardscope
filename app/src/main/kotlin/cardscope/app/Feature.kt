package cardscope.app

import android.app.Activity
import android.net.Uri
import android.nfc.NfcAdapter
import android.view.View
import cardscope.app.certificates.CertificateFeature
import cardscope.nfc.TappedTag

/**
 * One thing the app reads over NFC, with its own screens. A new one implements this and is added to
 * [features]; MainActivity does not change. It reads only through the read-only handles of [TappedTag].
 */
interface Feature {
    val title: String

    /** Which tags reader mode hands to this feature. */
    val readerFlags: Int get() = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B

    val view: View

    /** A tag was tapped while this feature is shown. On the reader's thread; the tag is gone when this returns. */
    fun onTag(tag: TappedTag)

    /** [onTag] did not finish: the tag left, or answered something unexpected. On the reader's thread. */
    fun onTagFailed()

    /** True when the feature had a screen of its own to leave. */
    fun onBack(): Boolean

    /** The app left the foreground. Anything revealed is masked again before this returns. */
    fun onPause()
}

/** What the app gives its features. */
interface Host {
    val activity: Activity

    /** The system's file picker; [then] runs when a file was chosen. */
    fun openDocument(then: (Uri) -> Unit)

    fun createDocument(suggestedName: String, mimeType: String, then: (Uri) -> Unit)

    /** Whether screenshots and the recent-apps picture are blocked. */
    fun setSecure(secure: Boolean)
}

fun features(host: Host): List<Feature> = listOf(CertificateFeature(host))
