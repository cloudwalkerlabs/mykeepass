package dev.fanchao.mykeepass

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import org.json.JSONArray
import org.json.JSONObject
import java.nio.CharBuffer
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

@RequiresApi(34)
class PasskeyActivity : Activity() {
    private data class Vault(val id: String, val name: String)
    private data class Request(
        val create: Boolean,
        val options: JSONObject,
        val caller: CallingAppInfo,
        val hash: ByteArray?,
    ) {
        val rpId: String = if (create) options.getJSONObject("rp").getString("id") else options.getString("rpId")
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val active = AtomicBoolean(true)
    private val accountSelection = AtomicReference<CompletableFuture<Int>?>()
    private lateinit var password: EditText
    private lateinit var keyButton: Button
    private lateinit var status: TextView
    private var keyFile: ByteArray? = null
    private var pickingKey = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val request = runCatching { readRequest() }.getOrNull()
        if (request == null) {
            finish()
            return
        }

        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val inset = (24 * resources.displayMetrics.density).toInt()
            setPadding(inset, inset, inset, inset)
            setOnApplyWindowInsetsListener { view, insets ->
                val safe = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(inset + safe.left, inset + safe.top, inset + safe.right, inset + safe.bottom)
                insets
            }
        }
        content.addView(TextView(this).apply {
            setText(if (request.create) R.string.passkey_create else R.string.passkey_sign_in)
            textSize = 24f
        })
        content.addView(TextView(this).apply {
            text = request.rpId
            textSize = 18f
        })
        if (request.create) {
            content.addView(TextView(this).apply {
                text = request.options.getJSONObject("user").optString("name")
            })
        }
        val vaultPicker = Spinner(this)
        content.addView(vaultPicker)
        password = EditText(this).apply {
            setHint(R.string.passkey_vault_password)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            isSingleLine = true
            isSaveEnabled = false
        }
        content.addView(password)
        keyButton = Button(this).apply {
            setText(R.string.passkey_choose_key_file)
            setOnClickListener { pickKey() }
        }
        content.addView(keyButton)
        val submit = Button(this).apply {
            setText(if (request.create) R.string.passkey_create else R.string.passkey_unlock)
            isEnabled = false
        }
        content.addView(submit)
        content.addView(Button(this).apply {
            setText(R.string.passkey_cancel)
            setOnClickListener { finish() }
        })
        status = TextView(this)
        content.addView(status)
        setContentView(ScrollView(this).apply { addView(content) })

        worker.execute {
            val vaults = runCatching { loadVaults() }
            runOnUiThread update@{
                if (!requestIsActive()) return@update
                val entries = vaults.getOrElse {
                    status.text = it.message ?: "Could not load vaults."
                    return@update
                }
                if (entries.isEmpty()) {
                    status.setText(R.string.passkey_open_vault_first)
                    return@update
                }
                vaultPicker.adapter = ArrayAdapter(
                    this, android.R.layout.simple_spinner_dropdown_item, entries.map(Vault::name),
                )
                submit.isEnabled = true
                submit.setOnClickListener {
                    if (password.length() == 0) {
                        password.error = getString(R.string.passkey_vault_password)
                        return@setOnClickListener
                    }
                    val vault = entries[vaultPicker.selectedItemPosition]
                    val secret = takePassword()
                    val key = keyFile?.copyOf()
                    submit.isEnabled = false
                    keyButton.isEnabled = false
                    status.text = ""
                    worker.execute { perform(request, vault, secret, key, submit) }
                }
            }
        }
    }

    private fun readRequest(): Request? {
        return when (intent.action) {
            CREATE -> {
                val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                    ?: return null
                val credential = request.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
                val options = JSONObject(credential.requestJson)
                options.getJSONObject("user").getString("name")
                Request(true, options, request.callingAppInfo, credential.clientDataHash)
            }
            GET -> {
                val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
                    ?: return null
                val credential = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>()
                    .singleOrNull() ?: return null
                Request(false, JSONObject(credential.requestJson), request.callingAppInfo, credential.clientDataHash)
            }
            else -> null
        }
    }

    private fun loadVaults(): List<Vault> {
        System.loadLibrary("mykeepass_android")
        val values = response(listVaults(filesDir.absolutePath)) as JSONArray
        return List(values.length()) { index ->
            val vault = values.getJSONObject(index)
            Vault(vault.getString("id"), vault.getString("name"))
        }
    }

    private fun perform(request: Request, vault: Vault, secret: ByteArray, key: ByteArray?, submit: Button) {
        val result = try {
            runCatching {
                val origin = PasskeyCaller.identify(request.caller, request.rpId)
                val body = JSONObject()
                    .put("create", request.create)
                    .put("options", request.options)
                    .put("origin", origin.rpScope)
                    .put("clientOrigin", origin.clientOrigin)
                    .put("androidApp", origin.androidApp)
                check(requestIsActive())
                response(runPasskey(
                    filesDir.absolutePath, vault.id, secret, key, body.toString(),
                    request.hash.takeIf { origin.androidApp == null },
                )).toString()
            }
        } finally {
            secret.fill(0)
            key?.fill(0)
        }
        runOnUiThread {
            if (!requestIsActive()) return@runOnUiThread
            result.fold(
                onSuccess = { complete(request.create, it) },
                onFailure = {
                    val message = when (it) {
                        is ProviderFailure, is SecurityException -> it.message
                        else -> "Could not complete the passkey request."
                    }
                    // Let the user try another vault, password, or key file.
                    status.text = message
                    submit.isEnabled = true
                    keyButton.isEnabled = true
                },
            )
        }
    }

    private fun complete(create: Boolean, json: String) {
        val result = Intent()
        if (create) {
            PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
        } else {
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
        }
        setResult(RESULT_OK, result)
        finish()
    }

    @Keep
    fun requestIsActive(): Boolean = active.get()

    @Keep
    fun selectAccount(accountsJson: String): Int {
        val selection = CompletableFuture<Int>()
        accountSelection.set(selection)
        if (!requestIsActive()) return -1
        val accounts = JSONArray(accountsJson)
        val labels = Array(accounts.length()) { accounts.getString(it) }
        runOnUiThread {
            if (!requestIsActive()) return@runOnUiThread
            AlertDialog.Builder(this)
                .setTitle(R.string.passkey_choose_account)
                .setItems(labels) { _, index -> selection.complete(index) }
                .setNegativeButton(R.string.passkey_cancel) { _, _ -> finish() }
                .setOnCancelListener { finish() }
                .create().apply {
                    window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    show()
                }
        }
        val index = runCatching { selection.get(90, TimeUnit.SECONDS) }.getOrDefault(-1)
        accountSelection.compareAndSet(selection, null)
        if (index < 0) runOnUiThread { finish() }
        return index
    }

    private fun takePassword(): ByteArray {
        val text = password.text
        val chars = CharArray(text.length)
        text.getChars(0, text.length, chars, 0)
        text.clear()
        val encoded = try {
            Charsets.UTF_8.encode(CharBuffer.wrap(chars))
        } finally {
            chars.fill('\u0000')
        }
        return ByteArray(encoded.remaining()).also { bytes ->
            encoded.get(bytes)
            if (encoded.hasArray()) encoded.array().fill(0)
        }
    }

    @Suppress("DEPRECATION")
    private fun pickKey() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
        pickingKey = true
        runCatching { startActivityForResult(intent, PICK_KEY) }.onFailure {
            pickingKey = false
            status.text = "Could not open the document picker."
        }
    }

    @Deprecated("Uses the platform document picker.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != PICK_KEY) return
        pickingKey = false
        val uri = data?.data ?: return
        if (resultCode != RESULT_OK) return
        worker.execute {
            val bytes = runCatching { contentResolver.openInputStream(uri)?.use { it.readNBytes(MAX_KEY_FILE + 1) } }
                .getOrNull()
            runOnUiThread {
                if (!requestIsActive() || bytes == null || bytes.size > MAX_KEY_FILE) {
                    bytes?.fill(0)
                    if (requestIsActive()) status.text = "Could not read the key file."
                    return@runOnUiThread
                }
                keyFile?.fill(0)
                keyFile = bytes
                keyButton.setText(R.string.passkey_key_file_selected)
            }
        }
    }

    override fun onPause() {
        if (::password.isInitialized) password.text.clear()
        super.onPause()
    }

    override fun onStop() {
        if (!pickingKey) finish()
        super.onStop()
    }

    override fun finish() {
        active.set(false)
        accountSelection.get()?.complete(-1)
        super.finish()
    }

    override fun onDestroy() {
        active.set(false)
        accountSelection.get()?.complete(-1)
        keyFile?.fill(0)
        worker.shutdown()
        super.onDestroy()
    }

    private class ProviderFailure(message: String) : Exception(message)

    private fun response(json: String?): Any {
        val result = JSONObject(json ?: throw ProviderFailure("Could not access the vault."))
        if (result.has("error")) throw ProviderFailure(result.getString("error"))
        return result.get("value")
    }

    private external fun listVaults(dataDir: String): String?
    private external fun runPasskey(
        dataDir: String, vaultId: String, password: ByteArray, keyFile: ByteArray?, request: String, hash: ByteArray?,
    ): String?

    companion object {
        const val CREATE = "dev.fanchao.mykeepass.CREATE_PASSKEY"
        const val GET = "dev.fanchao.mykeepass.GET_PASSKEY"
        private const val PICK_KEY = 101
        private const val MAX_KEY_FILE = 1024 * 1024
    }
}
