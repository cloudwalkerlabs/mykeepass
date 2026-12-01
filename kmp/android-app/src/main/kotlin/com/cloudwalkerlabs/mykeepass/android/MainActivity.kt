package com.cloudwalkerlabs.mykeepass.android

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.cloudwalkerlabs.mykeepass.bridge.AndroidScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.PlatformOperation
import com.cloudwalkerlabs.mykeepass.protocol.PlatformRequestPayload
import com.cloudwalkerlabs.mykeepass.ui.MyKeePassApp
import com.cloudwalkerlabs.mykeepass.ui.state.EnginePhase
import com.cloudwalkerlabs.mykeepass.ui.state.PickedKeyfile
import com.cloudwalkerlabs.mykeepass.ui.state.VaultAppController
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.atomic.AtomicReference

/**
 * Android Compose host using Storage Access Framework (SAF) [AndroidScopedFile]
 * URIs rather than assuming raw filesystem paths.
 */
class MainActivity : ComponentActivity() {
    private val lastLabel = AtomicReference<String?>(null)
    private var pendingPicker: CompletableDeferred<Uri?>? = null
    private lateinit var openDocumentLauncher: ActivityResultLauncher<Array<String>>
    private lateinit var createDocumentLauncher: ActivityResultLauncher<String>
    private var controller: VaultAppController? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        openDocumentLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            pendingPicker?.complete(uri)
            pendingPicker = null
        }
        createDocumentLauncher = registerForActivityResult(
            ActivityResultContracts.CreateDocument("application/octet-stream"),
        ) { uri ->
            pendingPicker?.complete(uri)
            pendingPicker = null
        }

        val demoVaultPath = intent.getStringExtra(EXTRA_DEMO_VAULT_PATH)
        val demoPassword = intent.getStringExtra(EXTRA_DEMO_PASSWORD)
        val demoThemeDark = intent.getBooleanExtra(EXTRA_DEMO_DARK_THEME, true)
        val demoOpenFirst = intent.getBooleanExtra(EXTRA_DEMO_OPEN_FIRST, false)
        val demoRevealPassword = intent.getBooleanExtra(EXTRA_DEMO_REVEAL_PASSWORD, false)

        val fileHandler = PlatformFileHandler { request: PlatformRequestPayload ->
            if (demoVaultPath != null) {
                val file = File(demoVaultPath)
                if (request.operation == PlatformOperation.FILE_CREATE && !file.exists()) {
                    file.parentFile?.mkdirs()
                    file.createNewFile()
                }
                lastLabel.set(file.name)
                return@PlatformFileHandler PlatformSelectionOutcome.Selected(
                    AndroidScopedFile(contentResolver, Uri.fromFile(file)),
                )
            }
            val uri = launchSafPicker(request.operation) ?: return@PlatformFileHandler PlatformSelectionOutcome.Cancelled
            runCatching {
                val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                contentResolver.takePersistableUriPermission(uri, flags)
            }
            lastLabel.set(resolveDisplayName(uri))
            PlatformSelectionOutcome.Selected(AndroidScopedFile(contentResolver, uri))
        }

        val client = MyKeePassClient.start(
            platformMainDispatcher = Dispatchers.Main.immediate,
            platformFileHandler = fileHandler,
        )
        val appController = VaultAppController(
            client = client,
            mainDispatcher = Dispatchers.Main.immediate,
            initialDarkTheme = demoThemeDark,
            fileLabelProvider = lastLabel::get,
            keyfilePicker = { pickKeyfileViaSaf() },
        )
        controller = appController

        setContent {
            val state by appController.uiState.collectAsState()

            if (demoVaultPath != null && demoPassword != null) {
                LaunchedEffect(state.enginePhase) {
                    if (state.enginePhase != EnginePhase.READY) return@LaunchedEffect
                    appController.selectVaultFile()
                    appController.uiState.first { it.selectedVaultHandle != null }
                    appController.updateMasterPassword(demoPassword)
                    appController.submitLockedForm()
                    appController.uiState.first { it.unlocked != null && !it.unlocked!!.searching }
                    if (demoOpenFirst) {
                        val firstId = appController.uiState.value.unlocked?.entries?.firstOrNull()?.id
                        if (firstId != null) {
                            appController.selectEntry(firstId)
                            appController.uiState.first { it.unlocked?.selectedDetail != null }
                            if (demoRevealPassword) {
                                appController.toggleRevealField("Password")
                            }
                        }
                    }
                }
            }

            MyKeePassApp(
                controller = appController,
                supportsKeyfilePicker = true,
            )
        }
    }

    override fun onDestroy() {
        controller?.close()
        controller = null
        super.onDestroy()
    }

    private suspend fun launchSafPicker(operation: PlatformOperation): Uri? {
        val deferred = CompletableDeferred<Uri?>()
        pendingPicker?.cancel()
        pendingPicker = deferred
        when (operation) {
            PlatformOperation.FILE_OPEN -> openDocumentLauncher.launch(arrayOf("*/*"))
            PlatformOperation.FILE_CREATE -> createDocumentLauncher.launch("vault.kdbx")
        }
        return deferred.await()
    }

    private suspend fun pickKeyfileViaSaf(): PickedKeyfile? {
        val uri = withContext(Dispatchers.Main.immediate) {
            launchSafPicker(PlatformOperation.FILE_OPEN)
        } ?: return null
        val label = resolveDisplayName(uri)
        val bytes = withContext(PlatformNativeBridge.ioDispatcher) {
            contentResolver.openInputStream(uri)?.use { it.readBytes() }
        } ?: return null
        return PickedKeyfile(label = label, bytes = bytes)
    }

    private fun resolveDisplayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    val name = cursor.getString(idx)
                    if (!name.isNullOrBlank()) return name
                }
            }
        }
        return uri.lastPathSegment ?: "scoped-vault.kdbx"
    }

    companion object {
        const val EXTRA_DEMO_VAULT_PATH = "com.cloudwalkerlabs.mykeepass.extra.DEMO_VAULT_PATH"
        const val EXTRA_DEMO_PASSWORD = "com.cloudwalkerlabs.mykeepass.extra.DEMO_PASSWORD"
        const val EXTRA_DEMO_DARK_THEME = "com.cloudwalkerlabs.mykeepass.extra.DEMO_DARK_THEME"
        const val EXTRA_DEMO_OPEN_FIRST = "com.cloudwalkerlabs.mykeepass.extra.DEMO_OPEN_FIRST"
        const val EXTRA_DEMO_REVEAL_PASSWORD = "com.cloudwalkerlabs.mykeepass.extra.DEMO_REVEAL_PASSWORD"
    }
}
