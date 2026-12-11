package cardscope.app.certificates

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Typeface
import android.net.Uri
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import cardscope.app.Feature
import cardscope.app.Host
import cardscope.cards.CardReading
import cardscope.cards.readCard
import cardscope.cert.Certificate
import cardscope.cert.CertificateFile
import cardscope.cert.Element
import cardscope.cert.circuitTable
import cardscope.cert.compare
import cardscope.cert.fixtureTemplate
import cardscope.cert.hiddenExtensions
import cardscope.cert.line
import cardscope.cert.maskedReport
import cardscope.cert.search
import cardscope.nfc.TappedTag
import java.io.ByteArrayOutputStream
import kotlin.concurrent.thread

/** The certificate viewer. Certificates are kept in memory only and gone when the app is closed. */
class CertificateFeature(private val host: Host) : Feature {
    private class Loaded(val source: String, val certificate: Certificate)

    private sealed interface Screen {
        data object Home : Screen
        class Tree(val certificate: Certificate) : Screen {
            var firstRow = 0
            var query = ""
        }
        class Detail(val certificate: Certificate, val element: Element) : Screen
        class Plain(val title: String, val text: String) : Screen
        class Template(val certificate: Certificate) : Screen
    }

    override val title = "Certificates"

    private val context = host.activity
    private val container = FrameLayout(context)
    override val view: View get() = container

    private val loaded = ArrayList<Loaded>()
    private val stack = arrayListOf<Screen>(Screen.Home)
    private var status = "Hold a card to the back of the phone, or open a certificate file."
    private var revealed = false

    init {
        render()
    }

    override fun onTag(tag: TappedTag) {
        when (val reading = readCard(tag)) {
            is CardReading.Certificates -> {
                val parsed = reading.certificates.mapNotNull { runCatching { Certificate.parse(it) }.getOrNull() }
                val bad = reading.certificates.size - parsed.size
                context.runOnUiThread {
                    add(reading.profile, parsed)
                    status = "${reading.profile}: ${parsed.size} certificate(s) read without a PIN." +
                        if (bad > 0) " $bad could not be parsed." else ""
                    home()
                }
            }
            is CardReading.Unknown -> {
                val info = reading.info
                val text = buildString {
                    appendLine("No card profile matches this card. Nothing more was sent to it.")
                    appendLine()
                    appendLine("Technologies: ${info.technologies.joinToString()}")
                    for ((name, value) in info.details) appendLine("$name: $value")
                }
                context.runOnUiThread {
                    status = text
                    home()
                }
            }
        }
    }

    override fun onTagFailed() = context.runOnUiThread {
        status = "The card was not read to the end. Hold it still against the phone and try again."
        home()
    }

    override fun onBack(): Boolean {
        if (stack.size == 1) return false
        stack.removeAt(stack.lastIndex)
        render()
        return true
    }

    override fun onPause() {
        if (!revealed) return
        revealed = false
        render()
    }

    private fun add(source: String, certificates: List<Certificate>) {
        for (c in certificates) if (loaded.none { it.certificate.der.contentEquals(c.der) }) loaded.add(Loaded(source, c))
    }

    private fun home() {
        revealed = false
        host.setSecure(false)
        stack.subList(1, stack.size).clear()
        render()
    }

    private fun open(screen: Screen) {
        stack.add(screen)
        render()
    }

    private fun render() {
        val screen = stack.last()
        if (revealed) host.setSecure(true)
        container.removeAllViews()
        container.addView(
            when (screen) {
                Screen.Home -> homeView()
                is Screen.Tree -> treeView(screen)
                is Screen.Detail -> detailView(screen)
                is Screen.Plain -> plainView(screen)
                is Screen.Template -> templateView(screen)
            },
        )
    }

    private fun homeView(): View {
        val column = column()
        column.addView(text(status))
        column.addView(button("Open certificate file") { host.openDocument(::openFile) })
        loaded.forEachIndexed { i, l ->
            column.addView(
                button("${i + 1}. ${l.certificate.title}\n${l.source}, ${l.certificate.der.size} bytes") { open(Screen.Tree(l.certificate)) },
            )
        }
        if (loaded.size >= 2) column.addView(button("Compare two certificates") { chooseTwo() })
        if (loaded.isNotEmpty()) {
            column.addView(
                button("Forget all certificates") {
                    loaded.clear()
                    status = "Forgotten."
                    render()
                },
            )
        }
        return ScrollView(context).apply { addView(column) }
    }

    private fun treeView(screen: Screen.Tree): View {
        val certificate = screen.certificate
        val list = ListView(context)
        val rows = ArrayList<Element>()
        val count = text("").apply { textSize = 12f }
        val adapter = object : ArrayAdapter<Element>(context, 0, rows) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val row = convertView as? TextView ?: text("").apply { textSize = 12f }
                val e = rows[position]
                val n = e.node
                val value = if (e.children.isEmpty()) "\n= " + (certificate.value(e, revealed)?.take(80) ?: "•••") else ""
                // Among search results the parents are missing, so each row says where it is.
                val found = screen.query.isNotBlank()
                val place = if (found && '/' in e.path) "\nin " + e.path.substringBeforeLast('/') else ""
                row.text = "${e.name}  ${n.typeName}\n${bytes(n.length)}  @${n.offset}  hl=${n.headerLength}" +
                    (if (e.encapsulated) "  (encapsulated)" else "") + value + place
                row.setPadding(16 + if (found) 0 else e.depth * 28, 12, 16, 12)
                return row
            }
        }
        fun filter() {
            rows.clear()
            rows.addAll(certificate.search(screen.query, revealed))
            adapter.notifyDataSetChanged()
            count.text = "${rows.size} of ${certificate.elements.size} fields"
        }
        list.adapter = adapter
        filter()
        list.setSelection(screen.firstRow)
        list.setOnItemClickListener { _, _, position, _ ->
            screen.firstRow = list.firstVisiblePosition
            open(Screen.Detail(certificate, rows[position]))
        }
        val search = EditText(context).apply {
            hint = "Search: name, value, \"3 bytes\""
            setSingleLine()
            // What is typed here may be a personal value: the keyboard must not learn it.
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_ACTION_SEARCH or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            setText(screen.query)
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(s: Editable) {
                    screen.query = s.toString()
                    filter()
                    list.setSelection(0)
                }
            })
        }
        val bar = LinearLayout(context)
        bar.addView(revealButton { screen.firstRow = list.firstVisiblePosition })
        bar.addView(button("Circuit table") { open(Screen.Plain("Circuit table", certificate.circuitTable())) })
        bar.addView(button("Copy report") { copy(certificate.maskedReport()) })
        bar.addView(button("Save report") { save("cardscope-report.txt", "text/plain", certificate.maskedReport().toByteArray()) })
        bar.addView(button("Export DER") { exportDer(certificate) })
        bar.addView(button("Export fixture template") { open(Screen.Template(certificate)) })
        return column().apply {
            addView(HorizontalScrollView(context).apply { addView(bar) })
            addView(search)
            addView(count)
            addView(list, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        }
    }

    private fun detailView(screen: Screen.Detail): View {
        val e = screen.element
        val column = column()
        column.addView(revealButton {})
        column.addView(text("${e.path}\n\n${screen.certificate.line(e, revealed).trim()}"))
        column.addView(text("${bytes(e.node.length)} of content, ${bytes(e.node.end - e.node.offset)} with the header."))
        screen.certificate.value(e, revealed)?.let { column.addView(text("Value: $it")) }
        column.addView(mono("Bytes (offset, then hex):\n" + screen.certificate.hex(e, revealed)))
        return ScrollView(context).apply { addView(column) }
    }

    private fun plainView(screen: Screen.Plain): View {
        val column = column()
        column.addView(text(screen.title))
        column.addView(button("Copy") { copy(screen.text) })
        column.addView(HorizontalScrollView(context).apply { addView(mono(screen.text)) })
        return ScrollView(context).apply { addView(column) }
    }

    /** The template is shown in full, with what it left out, before it can be saved. */
    private fun templateView(screen: Screen.Template): View {
        val template = screen.certificate.fixtureTemplate()
        val column = column()
        column.addView(
            text(
                "Fixture template. Read it before saving: it holds no hidden value, but it does show the issuer, " +
                    "and the lengths and kinds of characters of what is hidden (for example how long your name is). " +
                    "Do not commit a template of a real card to the cardscope repository.",
            ),
        )
        val hidden = screen.certificate.hiddenExtensions()
        if (hidden.isNotEmpty()) {
            column.addView(
                text(
                    "Extensions whose values are hidden (their layout is kept):" +
                        hidden.joinToString("") { (name, note) -> "\n\n$name: $note" },
                ),
            )
        }
        column.addView(button("Save template") { save("cardscope-fixture-template.json", "application/json", template.toByteArray()) })
        column.addView(HorizontalScrollView(context).apply { addView(mono(template)) })
        return ScrollView(context).apply { addView(column) }
    }

    private fun revealButton(before: () -> Unit) = button(if (revealed) "Mask values" else "Reveal values") {
        before()
        revealed = !revealed
        if (!revealed) host.setSecure(false)
        render()
    }

    private fun bytes(n: Int) = if (n == 1) "1 byte" else "$n bytes"

    private fun chooseTwo() {
        val names = loaded.mapIndexed { i, l -> "${i + 1}. ${l.certificate.title} (${l.source})" }.toTypedArray()
        val chosen = ArrayList<Int>()
        AlertDialog.Builder(context)
            .setTitle("Choose two")
            .setMultiChoiceItems(names, null) { _, i, on -> if (on) chosen.add(i) else chosen.remove(i) }
            .setPositiveButton("Compare") { _, _ ->
                if (chosen.size == 2) {
                    val (a, b) = chosen.sorted().map { loaded[it].certificate }
                    open(Screen.Plain("Comparison", compare(a, b)))
                } else {
                    toast("Choose exactly two.")
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun exportDer(certificate: Certificate) {
        AlertDialog.Builder(context)
            .setTitle("This file identifies you")
            .setMessage(
                "The certificate holds your name, serial number and public key, unmasked. " +
                    "Keep it out of chats, notes and repositories, and choose a folder that does not sync to a cloud.",
            )
            .setPositiveButton("Export") { _, _ -> save("certificate.der", "application/pkix-cert", certificate.der) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun openFile(uri: Uri) {
        thread {
            val result = runCatching {
                val bytes = context.contentResolver.openInputStream(uri)!!.use { input ->
                    val out = ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    while (out.size() <= CertificateFile.MAX_BYTES) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        out.write(buffer, 0, read)
                    }
                    out.toByteArray()
                }
                CertificateFile.read(bytes)
            }
            context.runOnUiThread {
                result.onSuccess {
                    add("file", it)
                    status = "${it.size} certificate(s) opened from a file."
                }.onFailure { status = "That file could not be read as DER or PEM." }
                home()
            }
        }
    }

    private fun save(name: String, mimeType: String, bytes: ByteArray) {
        host.createDocument(name, mimeType) { uri ->
            thread {
                val ok = runCatching { context.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(bytes) } }.isSuccess
                context.runOnUiThread { toast(if (ok) "Saved." else "Could not save.") }
            }
        }
    }

    private fun copy(text: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("cardscope report", text))
        toast("Copied (values masked).")
    }

    private fun toast(message: String) = Toast.makeText(context, message, Toast.LENGTH_SHORT).show()

    private fun column() = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(24, 16, 24, 16)
    }

    private fun text(s: String) = TextView(context).apply {
        text = s
        textSize = 15f
        setPadding(8, 12, 8, 12)
    }

    private fun mono(s: String) = TextView(context).apply {
        text = s
        textSize = 11f
        typeface = Typeface.MONOSPACE
    }

    private fun button(label: String, action: () -> Unit) = Button(context).apply {
        text = label
        isAllCaps = false
        setOnClickListener { action() }
    }
}
