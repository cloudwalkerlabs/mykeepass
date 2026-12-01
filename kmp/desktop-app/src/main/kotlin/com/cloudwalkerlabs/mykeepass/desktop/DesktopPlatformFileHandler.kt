package com.cloudwalkerlabs.mykeepass.desktop

import com.cloudwalkerlabs.mykeepass.bridge.DesktopScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.PlatformOperation
import com.cloudwalkerlabs.mykeepass.protocol.PlatformRequestPayload
import com.cloudwalkerlabs.mykeepass.ui.state.PickedKeyfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.swing.Swing
import kotlinx.coroutines.withContext
import java.awt.FileDialog
import java.awt.Frame
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference

/**
 * Native desktop scoped file picker backed by AWT [FileDialog] (native
 * NSOpenPanel/NSSavePanel on macOS) and [DesktopScopedFile].
 */
class DesktopPlatformFileHandler(
    private val overrideVaultPath: Path? = null,
) : PlatformFileHandler {
    private val lastLabel = AtomicReference<String?>(null)

    fun lastSelectedLabel(): String? = lastLabel.get()

    override suspend fun selectFile(request: PlatformRequestPayload): PlatformSelectionOutcome {
        if (overrideVaultPath != null) {
            lastLabel.set(overrideVaultPath.fileName?.toString() ?: "disposable.kdbx")
            return PlatformSelectionOutcome.Selected(DesktopScopedFile(overrideVaultPath))
        }
        return withContext(Dispatchers.Swing) {
            val mode = when (request.operation) {
                PlatformOperation.FILE_CREATE -> FileDialog.SAVE
                PlatformOperation.FILE_OPEN -> FileDialog.LOAD
            }
            val title = when (request.operation) {
                PlatformOperation.FILE_CREATE -> "Create MyKeePass Vault (.kdbx)"
                PlatformOperation.FILE_OPEN -> "Open MyKeePass Vault (.kdbx)"
            }
            val dialog = FileDialog(null as Frame?, title, mode).apply {
                if (mode == FileDialog.SAVE) {
                    file = "vault.kdbx"
                }
                setFilenameFilter { _, name -> name.endsWith(".kdbx", ignoreCase = true) }
                isVisible = true
            }
            val dir = dialog.directory
            val file = dialog.file
            dialog.dispose()
            if (dir == null || file == null) {
                PlatformSelectionOutcome.Cancelled
            } else {
                var chosen = Path.of(dir, file)
                if (mode == FileDialog.SAVE && !chosen.fileName.toString().endsWith(".kdbx", ignoreCase = true)) {
                    chosen = chosen.resolveSibling("${chosen.fileName}.kdbx")
                }
                lastLabel.set(chosen.fileName.toString())
                PlatformSelectionOutcome.Selected(DesktopScopedFile(chosen))
            }
        }
    }

    suspend fun pickKeyfile(): PickedKeyfile? {
        val chosen: Path = withContext(Dispatchers.Swing) {
            val dialog = FileDialog(null as Frame?, "Select Keyfile", FileDialog.LOAD).apply {
                isVisible = true
            }
            val dir = dialog.directory
            val file = dialog.file
            dialog.dispose()
            if (dir == null || file == null) null else Path.of(dir, file)
        } ?: return null

        val bytes = withContext(PlatformNativeBridge.ioDispatcher) {
            Files.readAllBytes(chosen)
        }
        return PickedKeyfile(label = chosen.fileName.toString(), bytes = bytes)
    }
}
