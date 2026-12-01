@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.cloudwalkerlabs.mykeepass.desktop

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toAwtImage
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.runComposeUiTest
import androidx.compose.ui.unit.dp
import com.cloudwalkerlabs.mykeepass.bridge.DesktopScopedFile
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.ui.MyKeePassApp
import com.cloudwalkerlabs.mykeepass.ui.state.EnginePhase
import com.cloudwalkerlabs.mykeepass.ui.state.VaultAppController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.swing.Swing
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.concurrent.atomic.AtomicReference
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Verifies desktop Compose rendering and, when `-Dmykeepass.captureScreenshotsDir`
 * is set, saves real Skia-rendered screenshots of the M3 vertical slice backed
 * by the real Rust engine and a disposable copy of the KeePassXC 4.1 fixture.
 */
class DesktopScreenshotCaptureTest {
    private val fixturesDir: Path = Path.of(
        System.getProperty("mykeepass.fixturesDir")
            ?: Path.of("../../tests/fixtures").toAbsolutePath().normalize().toString(),
    )

    @Test
    fun renderDesktopVerticalSliceScreens() = runComposeUiTest {
        val outDirRaw = System.getProperty("mykeepass.captureScreenshotsDir")
        val outDir = outDirRaw?.let { Path.of(it).also { p -> Files.createDirectories(p) } }

        val tempDir = Files.createTempDirectory("mykeepass-m3-shots-")
        val copyPath = tempDir.resolve("PersonalVault.kdbx")
        Files.copy(
            fixturesDir.resolve("keepassxc-v41-full.kdbx"),
            copyPath,
            StandardCopyOption.REPLACE_EXISTING,
        )

        val lastLabel = AtomicReference<String?>(null)
        val handler = PlatformFileHandler {
            lastLabel.set(copyPath.fileName.toString())
            PlatformSelectionOutcome.Selected(DesktopScopedFile(copyPath))
        }
        val client = MyKeePassClient.start(
            platformMainDispatcher = Dispatchers.Swing,
            platformFileHandler = handler,
        )
        val controller = VaultAppController(
            client = client,
            mainDispatcher = Dispatchers.Swing,
            searchDebounceMs = 0L,
            initialDarkTheme = true,
            fileLabelProvider = lastLabel::get,
        )

        try {
            setContent {
                Box(Modifier.size(1200.dp, 760.dp)) {
                    MyKeePassApp(controller = controller, supportsKeyfilePicker = true)
                }
            }
            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }
            controller.selectVaultFile()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            waitForIdle()

            if (outDir != null) {
                savePng(onRoot().captureToImage().toAwtImage(), outDir.resolve("m3-compose-desktop-unlock.png"))
            }

            // Unlock real KeePassXC 4.1 fixture
            controller.updateMasterPassword("test-master-password")
            controller.submitLockedForm()
            waitUntil(timeoutMillis = 15_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.searching && u.entries.isNotEmpty() && u.selectedDetail != null
            }
            waitForIdle()
            assertTrue(controller.uiState.value.unlocked!!.entries.isNotEmpty())

            if (outDir != null) {
                savePng(onRoot().captureToImage().toAwtImage(), outDir.resolve("m3-compose-desktop-workspace-dark.png"))
            }

            // Reveal password and open editor for screenshot
            onNodeWithTag("edit_entry_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked?.editor != null }
            waitForIdle()
            if (outDir != null) {
                savePng(onRoot().captureToImage().toAwtImage(), outDir.resolve("m3-compose-desktop-editor.png"))
            }
            controller.cancelEditing()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked?.editor == null }

            // Light theme desktop workspace
            controller.setDarkTheme(false)
            waitForIdle()
            if (outDir != null) {
                savePng(onRoot().captureToImage().toAwtImage(), outDir.resolve("m3-compose-desktop-workspace-light.png"))
            }
        } finally {
            runBlocking { controller.shutdownAndClose() }
            Files.deleteIfExists(copyPath)
            Files.deleteIfExists(tempDir)
        }
    }

    private fun savePng(image: java.awt.image.BufferedImage, target: Path) {
        ImageIO.write(image, "png", target.toFile())
    }
}
