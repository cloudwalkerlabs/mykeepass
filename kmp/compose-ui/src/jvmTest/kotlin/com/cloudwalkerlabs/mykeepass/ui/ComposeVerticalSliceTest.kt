@file:OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)

package com.cloudwalkerlabs.mykeepass.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.runComposeUiTest
import androidx.compose.ui.test.withKeyDown
import androidx.compose.ui.unit.dp
import com.cloudwalkerlabs.mykeepass.bridge.DesktopScopedFile
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.Credentials
import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassRpcException
import com.cloudwalkerlabs.mykeepass.protocol.RpcErrorKind
import com.cloudwalkerlabs.mykeepass.protocol.SearchFilter
import com.cloudwalkerlabs.mykeepass.ui.state.EnginePhase
import com.cloudwalkerlabs.mykeepass.ui.state.PickedKeyfile
import com.cloudwalkerlabs.mykeepass.ui.state.VaultAppController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.swing.Swing
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ComposeVerticalSliceTest {
    private val fixturesDir: Path = Path.of(
        System.getProperty("mykeepass.fixturesDir")
            ?: Path.of("../../tests/fixtures").toAbsolutePath().normalize().toString(),
    )

    private fun startController(
        vaultPath: Path,
        keyfilePath: Path? = null,
        debounceMs: Long = 10L,
    ): VaultAppController {
        val lastLabel = AtomicReference<String?>(null)
        val handler = PlatformFileHandler {
            lastLabel.set(vaultPath.fileName.toString())
            PlatformSelectionOutcome.Selected(DesktopScopedFile(vaultPath))
        }
        val client = MyKeePassClient.start(
            platformMainDispatcher = Dispatchers.Swing,
            platformFileHandler = handler,
        )
        return VaultAppController(
            client = client,
            mainDispatcher = Dispatchers.Swing,
            searchDebounceMs = debounceMs,
            fileLabelProvider = lastLabel::get,
            keyfilePicker = if (keyfilePath != null) {
                {
                    PickedKeyfile(
                        label = keyfilePath.fileName.toString(),
                        bytes = Files.readAllBytes(keyfilePath),
                    )
                }
            } else {
                null
            },
        )
    }

    @Test
    fun createDisposableVaultLockAndReopenInRealRust() = runComposeUiTest {
        val tempDir = Files.createTempDirectory("mykeepass-m3-create-")
        val vaultFile = tempDir.resolve("disposable.kdbx")
        val controller = startController(vaultFile)
        try {
            setContent {
                Box(Modifier.size(1100.dp, 720.dp)) {
                    MyKeePassApp(controller = controller)
                }
            }

            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }

            onNodeWithTag("mode_create").performClick()
            onNodeWithTag("choose_vault_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }

            onNodeWithTag("vault_name_input").performTextClearance()
            onNodeWithTag("vault_name_input").performTextInput("M3 Disposable Vault")
            onNodeWithTag("master_password_input").performTextInput("disposable-m3-pass")
            onNodeWithTag("submit_locked_button").performClick()

            waitUntil(timeoutMillis = 15_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.searching
            }
            assertTrue(Files.exists(vaultFile), "created KDBX file must exist on disk")
            assertFalse(controller.uiState.value.unlocked!!.dirty, "newly created vault must be persisted")
            assertEquals("", controller.uiState.value.masterPasswordInput, "master password input must clear after unlock/create")
            onNodeWithTag("empty_list_title").assertIsDisplayed()

            // Lock and confirm all presentation secrets clear immediately.
            onNodeWithTag("lock_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked == null && !controller.uiState.value.isBusy }
            assertNull(controller.uiState.value.unlocked)
            assertEquals("", controller.uiState.value.masterPasswordInput)

            // Switch to Unlock and reopen the saved disposable vault.
            onNodeWithTag("mode_unlock").performClick()
            onNodeWithTag("choose_vault_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            onNodeWithTag("master_password_input").performTextInput("disposable-m3-pass")
            onNodeWithTag("submit_locked_button").performClick()
            waitUntil(timeoutMillis = 15_000L) { controller.uiState.value.unlocked != null }
            assertEquals(false, controller.uiState.value.unlocked!!.dirty)
        } finally {
            runBlocking { controller.shutdownAndClose() }
            Files.deleteIfExists(vaultFile)
            Files.deleteIfExists(tempDir)
        }
        val counts = PlatformNativeBridge.liveCounts()
        assertEquals(0L, counts.engines, "no leaked engines after create/reopen test")
        assertEquals(0L, counts.buffers, "no leaked buffers after create/reopen test")
    }

    @Test
    fun keepassXcFixtureSearchRevealEditSaveLockPreservesLosslessData() = runComposeUiTest {
        val tempDir = Files.createTempDirectory("mykeepass-m3-fixture-")
        val copyPath = tempDir.resolve("keepassxc-v41-copy.kdbx")
        Files.copy(
            fixturesDir.resolve("keepassxc-v41-full.kdbx"),
            copyPath,
            StandardCopyOption.REPLACE_EXISTING,
        )
        val controller = startController(copyPath)
        var editedEntryId: String? = null
        var originalRevealedPassword: String? = null
        try {
            setContent {
                Box(Modifier.size(1200.dp, 780.dp)) {
                    MyKeePassApp(controller = controller)
                }
            }

            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }
            onNodeWithTag("choose_vault_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            onNodeWithTag("master_password_input").performTextInput("test-master-password")
            onNodeWithTag("submit_locked_button").performClick()

            waitUntil(timeoutMillis = 15_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.searching && u.entries.isNotEmpty() && u.selectedDetail != null
            }

            val initialUnlocked = controller.uiState.value.unlocked!!
            assertTrue(initialUnlocked.entries.size >= 2, "KeePassXC fixture should contain multiple entries")

            // Verify password is hidden by default until explicit reveal.
            onNodeWithTag("detail_password_value").assertTextContains("••••••••••••")
            onNodeWithTag("reveal_password_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked?.revealedFields?.containsKey("Password") == true }
            originalRevealedPassword = controller.uiState.value.unlocked!!.revealedFields["Password"]
            assertNotNull(originalRevealedPassword)
            assertTrue(originalRevealedPassword!!.isNotEmpty())
            onNodeWithTag("detail_password_value").assertTextContains(originalRevealedPassword!!)

            // Hide revealed secret again.
            onNodeWithTag("reveal_password_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked?.revealedFields?.isEmpty() == true }
            onNodeWithTag("detail_password_value").assertTextContains("••••••••••••")

            // Edit entry title & notes without modifying password, then save.
            editedEntryId = initialUnlocked.selectedEntryId!!.value
            onNodeWithTag("edit_entry_button").performClick()
            waitUntil(timeoutMillis = 3_000L) { controller.uiState.value.unlocked?.editor != null }
            onNodeWithTag("edit_title_input").performTextClearance()
            onNodeWithTag("edit_title_input").performTextInput("M3 Updated Fixture Entry")
            onNodeWithTag("edit_notes_input").performTextClearance()
            onNodeWithTag("edit_notes_input").performTextInput("Edited safely via Compose M3")
            onNodeWithTag("save_edit_button").performClick()

            waitUntil(timeoutMillis = 10_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.saving && u.editor == null && u.selectedDetail?.summary?.title == "M3 Updated Fixture Entry"
            }
            assertFalse(controller.uiState.value.unlocked!!.dirty, "save must persist cleanly to disk")

            // Search for the newly edited title.
            onNodeWithTag("search_input").performTextInput("M3 Updated")
            waitUntil(timeoutMillis = 5_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.searching && u.entries.size == 1 && u.entries.first().title == "M3 Updated Fixture Entry"
            }

            // Lock vault and assert secrets cleared.
            onNodeWithTag("lock_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked == null && !controller.uiState.value.isBusy }
            assertNull(controller.uiState.value.unlocked)
        } finally {
            runBlocking { controller.shutdownAndClose() }
        }

        // Reopen the saved file in a brand-new engine to prove persistence & lossless metadata preservation.
        val verifyClient = MyKeePassClient.start(
            platformFileHandler = PlatformFileHandler {
                PlatformSelectionOutcome.Selected(DesktopScopedFile(copyPath))
            },
        )
        try {
            runBlocking {
                verifyClient.negotiate()
                val handle = verifyClient.selectFile(
                    com.cloudwalkerlabs.mykeepass.protocol.FilesSelectMode.OPEN,
                    com.cloudwalkerlabs.mykeepass.protocol.FilesSelectPurpose.VAULT,
                ).fileHandle
                val rev = verifyClient.unlockVault(handle, Credentials(password = "test-master-password"))

                // Verify edited entry persisted and original password remained intact.
                val updated = verifyClient.searchEntries(rev.session, query = "M3 Updated Fixture Entry").entries
                assertEquals(1, updated.size)
                assertEquals(editedEntryId, updated.first().id.value)
                val detail = verifyClient.entryDetails(rev.session, updated.first().id).entry
                assertEquals("Edited safely via Compose M3", detail.notes)
                val revealed = verifyClient.revealField(rev.session, updated.first().id, "Password").value
                assertEquals(originalRevealedPassword, revealed, "untouched password must survive metadata edit")

                // Verify passkey & attachment entries remain intact and private key export is still denied.
                val passkeys = verifyClient.searchEntries(rev.session, query = "", filter = SearchFilter.PASSKEYS).entries
                assertTrue(passkeys.isNotEmpty(), "passkey entry must be preserved losslessly")
                val err = assertFailsWith<MyKeePassRpcException> {
                    verifyClient.revealField(rev.session, passkeys.first().id, "KPEX_PASSKEY_PRIVATE_KEY_PEM")
                }
                assertEquals(RpcErrorKind.CAPABILITY_MISSING, err.kind)

                val attachments = verifyClient.searchEntries(rev.session, query = "", filter = SearchFilter.ATTACHMENTS).entries
                assertTrue(attachments.isNotEmpty(), "attachments must be preserved losslessly")

                verifyClient.lockVault()
                verifyClient.shutdownAndDestroy()
            }
        } finally {
            verifyClient.close()
            Files.deleteIfExists(copyPath)
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun unlockWithXmlV2KeyfileViaBinaryTransfer() = runComposeUiTest {
        val tempDir = Files.createTempDirectory("mykeepass-m3-keyfile-")
        val vaultCopy = tempDir.resolve("keyfile-vault.kdbx")
        val keyfilePath = fixturesDir.resolve("keepassxc-v41.keyx")
        Files.copy(fixturesDir.resolve("keepassxc-v41-keyfile.kdbx"), vaultCopy, StandardCopyOption.REPLACE_EXISTING)

        val controller = startController(vaultCopy, keyfilePath = keyfilePath)
        try {
            setContent {
                Box(Modifier.size(1000.dp, 700.dp)) {
                    MyKeePassApp(controller = controller)
                }
            }
            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }
            onNodeWithTag("choose_vault_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            onNodeWithTag("attach_keyfile_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedKeyfileTransfer != null }
            onNodeWithTag("master_password_input").performTextInput("keyfile-pass-42")
            onNodeWithTag("submit_locked_button").performClick()

            waitUntil(timeoutMillis = 15_000L) { controller.uiState.value.unlocked != null && !controller.uiState.value.unlocked!!.searching }
            assertTrue(controller.uiState.value.unlocked!!.entries.isNotEmpty())
        } finally {
            runBlocking { controller.shutdownAndClose() }
            Files.deleteIfExists(vaultCopy)
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun lockDuringInFlightWorkCannotRestoreSecrets() = runComposeUiTest {
        val tempDir = Files.createTempDirectory("mykeepass-m3-race-")
        val copyPath = tempDir.resolve("race-fixture.kdbx")
        Files.copy(fixturesDir.resolve("keepassxc-v41-full.kdbx"), copyPath, StandardCopyOption.REPLACE_EXISTING)
        val controller = startController(copyPath, debounceMs = 0L)
        try {
            setContent {
                Box(Modifier.size(1100.dp, 720.dp)) {
                    MyKeePassApp(controller = controller)
                }
            }
            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }
            controller.selectVaultFile()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            controller.updateMasterPassword("test-master-password")
            controller.submitLockedForm()
            waitUntil(timeoutMillis = 15_000L) {
                val u = controller.uiState.value.unlocked
                u != null && u.entries.isNotEmpty() && u.selectedDetail != null
            }

            val entryId = controller.uiState.value.unlocked!!.entries.first().id
            // Fire concurrent in-flight search, detail, reveal, and immediately race with lock.
            runBlocking {
                val job = launch(Dispatchers.Swing) {
                    controller.updateSearchQuery("a")
                    controller.selectEntry(entryId)
                    controller.toggleRevealField("Password")
                    controller.lockVault()
                }
                job.join()
                // Wait long enough for any late engine responses to arrive if they weren't revoked/ignored.
                delay(400)
            }
            waitUntil(timeoutMillis = 5_000L) { !controller.uiState.value.isBusy }
            assertNull(controller.uiState.value.unlocked, "late responses after lock must never restore unlocked state or secrets")
            assertEquals("", controller.uiState.value.masterPasswordInput)
        } finally {
            runBlocking { controller.shutdownAndClose() }
            Files.deleteIfExists(copyPath)
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun compactResponsiveNavigationAndKeyboardLockShortcut() = runComposeUiTest {
        val tempDir = Files.createTempDirectory("mykeepass-m3-compact-")
        val copyPath = tempDir.resolve("compact-fixture.kdbx")
        Files.copy(fixturesDir.resolve("keepassxc-v41-full.kdbx"), copyPath, StandardCopyOption.REPLACE_EXISTING)
        val controller = startController(copyPath)
        try {
            setContent {
                Box(Modifier.size(390.dp, 844.dp)) {
                    MyKeePassApp(controller = controller)
                }
            }
            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }
            onNodeWithTag("choose_vault_button").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            onNodeWithTag("master_password_input").performTextInput("test-master-password")
            onNodeWithTag("submit_locked_button").performClick()

            waitUntil(timeoutMillis = 15_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.searching && u.entries.isNotEmpty()
            }

            // Compact phone width starts on the list view and drills into detail on tap.
            val firstId = controller.uiState.value.unlocked!!.entries.first().id.value
            onNodeWithTag("entry_list").assertIsDisplayed()
            onNodeWithTag("entry_row_$firstId").performClick()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked?.selectedDetail != null }
            onNodeWithTag("compact_back_button").assertIsDisplayed()
            onNodeWithTag("detail_title").assertIsDisplayed()

            // Navigate back to list.
            onNodeWithTag("compact_back_button").performClick()
            onNodeWithTag("entry_list").assertIsDisplayed()

            // Verify Ctrl+L keyboard shortcut locks the vault.
            onNodeWithTag("search_input").performClick()
            onNodeWithTag("search_input").performKeyInput {
                withKeyDown(Key.CtrlLeft) {
                    pressKey(Key.L)
                }
            }
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.unlocked == null && !controller.uiState.value.isBusy }
            assertNull(controller.uiState.value.unlocked)
        } finally {
            runBlocking { controller.shutdownAndClose() }
            Files.deleteIfExists(copyPath)
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun tenThousandEntrySearchAndPaginationStaysResponsive() = runComposeUiTest {
        val repoRoot = Path.of(
            System.getProperty("mykeepass.repoRoot")
                ?: Path.of("../..").toAbsolutePath().normalize().toString(),
        )
        val tempDir = Files.createTempDirectory("mykeepass-m3-10k-")
        val vaultPath = tempDir.resolve("synthetic-10k.kdbx")

        // Generate a fresh disposable 10,000-entry KDBX 4.1 vault using the real Rust engine.
        val releaseBin = repoRoot.resolve("target/release/examples/gen_synthetic_vault")
        val debugBin = repoRoot.resolve("target/debug/examples/gen_synthetic_vault")
        val cmd = when {
            Files.isExecutable(releaseBin) -> listOf(
                releaseBin.toString(),
                vaultPath.toString(),
                "10000",
                "synthetic-m3-pass",
                "--fast-kdf",
            )
            Files.isExecutable(debugBin) -> listOf(
                debugBin.toString(),
                vaultPath.toString(),
                "10000",
                "synthetic-m3-pass",
                "--fast-kdf",
            )
            else -> listOf(
                System.getenv("CARGO") ?: "cargo",
                "run",
                "--quiet",
                "-p",
                "mykeepass-core",
                "--example",
                "gen_synthetic_vault",
                "--locked",
                "--",
                vaultPath.toString(),
                "10000",
                "synthetic-m3-pass",
                "--fast-kdf",
            )
        }
        val proc = ProcessBuilder(cmd).directory(repoRoot.toFile()).redirectErrorStream(true).start()
        val output = proc.inputStream.bufferedReader().readText()
        assertEquals(0, proc.waitFor(), "failed to generate 10k vault: $output")

        val controller = startController(vaultPath, debounceMs = 0L)
        try {
            setContent {
                Box(Modifier.size(1200.dp, 780.dp)) {
                    MyKeePassApp(controller = controller)
                }
            }
            waitUntil(timeoutMillis = 10_000L) { controller.uiState.value.enginePhase == EnginePhase.READY }
            controller.selectVaultFile()
            waitUntil(timeoutMillis = 5_000L) { controller.uiState.value.selectedVaultHandle != null }
            controller.updateMasterPassword("synthetic-m3-pass")
            controller.submitLockedForm()
            waitUntil(timeoutMillis = 20_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.searching && u.entries.size == 200 && u.nextCursor != null
            }

            // Exercise pagination ("Load more") from 200 -> 400 rows.
            controller.loadMoreEntries()
            waitUntil(timeoutMillis = 10_000L) {
                val u = controller.uiState.value.unlocked
                u != null && !u.loadingMore && u.entries.size == 400
            }

            // Execute 20 changed-query searches across 10,000 entries and verify responsiveness.
            val samplesMs = mutableListOf<Double>()
            for (idx in 0 until 20) {
                val needle = "Item %05d".format(idx * 499)
                val t0 = System.nanoTime()
                controller.updateSearchQuery(needle)
                waitUntil(timeoutMillis = 5_000L) {
                    val u = controller.uiState.value.unlocked
                    u != null && !u.searching && u.entries.size == 1 && u.entries.first().title == needle
                }
                samplesMs += (System.nanoTime() - t0) / 1_000_000.0
            }
            samplesMs.sort()
            val p95 = samplesMs[((samplesMs.size * 95 + 99) / 100 - 1).coerceAtLeast(0)]
            println("M3 10k-entry Compose UI search (n=20): median=%.2fms p95=%.2fms".format(samplesMs[samplesMs.size / 2], p95))
            assertTrue(p95 < 500.0, "10,000-entry UI search should remain responsive (p95=$p95 ms)")
        } finally {
            runBlocking { controller.shutdownAndClose() }
            Files.deleteIfExists(vaultPath)
            Files.deleteIfExists(tempDir)
        }
    }
}
