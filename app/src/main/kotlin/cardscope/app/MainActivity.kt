package cardscope.app

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.nfc.NfcAdapter
import android.os.Bundle
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

/** The shell: reader mode while the app is in front, the file pickers, and which feature is shown. */
class MainActivity : Activity(), Host {
    private lateinit var all: List<Feature>
    private lateinit var current: Feature
    private lateinit var content: FrameLayout
    private lateinit var nfcState: TextView

    private var nextRequest = 1
    private val pending = HashMap<Int, (Uri) -> Unit>()

    override val activity: Activity get() = this

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        all = features(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
        }
        nfcState = TextView(this).apply { setPadding(32, 16, 32, 0) }
        root.addView(nfcState)
        // A picker only once there is something to pick.
        if (all.size > 1) {
            val bar = LinearLayout(this)
            for (f in all) bar.addView(Button(this).apply { text = f.title; setOnClickListener { show(f) } })
            root.addView(bar)
        }
        content = FrameLayout(this)
        root.addView(content, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
        current = all.first()
        content.addView(current.view)
    }

    private fun show(feature: Feature) {
        if (feature === current) return
        current.onPause()
        current = feature
        content.removeAllViews()
        content.addView(feature.view)
        readerMode()
    }

    private fun readerMode() {
        val adapter = NfcAdapter.getDefaultAdapter(this)
        nfcState.text = when {
            adapter == null -> "This phone has no NFC: certificate files only."
            !adapter.isEnabled -> "NFC is off. Turn it on to read a card."
            else -> "Ready for a card."
        }
        val feature = current
        adapter?.enableReaderMode(
            this,
            { tag ->
                runOnUiThread { nfcState.text = "Reading: keep the card still." }
                try {
                    feature.onTag(AndroidTag(tag))
                } catch (e: Exception) {
                    // Nothing about it is logged.
                    feature.onTagFailed()
                }
                runOnUiThread { nfcState.text = "Done. You can remove the card." }
            },
            feature.readerFlags or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
            null,
        )
    }

    override fun onResume() {
        super.onResume()
        // Everything is masked after a pause, so screenshots are allowed again.
        setSecure(false)
        readerMode()
    }

    override fun onPause() {
        NfcAdapter.getDefaultAdapter(this)?.disableReaderMode(this)
        // Leaves the window secure: the picture for the recent apps is taken after this.
        current.onPause()
        super.onPause()
    }

    @Deprecated("The platform's back key, for an activity without androidx.")
    override fun onBackPressed() {
        if (!current.onBack()) {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    override fun setSecure(secure: Boolean) {
        if (secure) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun openDocument(then: (Uri) -> Unit) =
        pick(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), then)

    override fun createDocument(suggestedName: String, mimeType: String, then: (Uri) -> Unit) =
        pick(
            Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(mimeType)
                .putExtra(Intent.EXTRA_TITLE, suggestedName),
            then,
        )

    private fun pick(intent: Intent, then: (Uri) -> Unit) {
        val request = nextRequest++
        pending[request] = then
        try {
            startActivityForResult(intent, request)
        } catch (e: ActivityNotFoundException) {
            pending.remove(request)
            Toast.makeText(this, "No file picker on this phone.", Toast.LENGTH_LONG).show()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val then = pending.remove(requestCode) ?: return
        val uri = data?.data
        if (resultCode == RESULT_OK && uri != null) then(uri)
    }
}
