@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.cloudwalkerlabs.mykeepass.ui

import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.window.ComposeUIViewController
import com.cloudwalkerlabs.mykeepass.bridge.IosScopedFile
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.client.PlatformFileHandler
import com.cloudwalkerlabs.mykeepass.client.PlatformSelectionOutcome
import com.cloudwalkerlabs.mykeepass.protocol.PlatformOperation
import com.cloudwalkerlabs.mykeepass.protocol.PlatformRequestPayload
import com.cloudwalkerlabs.mykeepass.ui.state.EnginePhase
import com.cloudwalkerlabs.mykeepass.ui.state.VaultAppController
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import platform.Foundation.NSDate
import platform.Foundation.NSProcessInfo
import platform.Foundation.NSURL
import platform.Foundation.timeIntervalSince1970
import platform.UIKit.UIApplication
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UIKit.UIViewController
import platform.UIKit.UIWindow
import platform.UIKit.UIWindowScene
import platform.UniformTypeIdentifiers.UTTypeData
import platform.UniformTypeIdentifiers.UTTypeFolder
import platform.darwin.NSObject

/**
 * Native iOS `UIDocumentPickerViewController` + security-scoped `IosScopedFile`
 * handler for the Compose Multiplatform vertical slice.
 */
private class IosPlatformFileHandler(
    private val overrideVaultUrl: NSURL? = null,
) : PlatformFileHandler {
    private var lastLabel: String? = null
    private var activeDelegate: PickerDelegate? = null

    fun lastSelectedLabel(): String? = lastLabel

    override suspend fun selectFile(request: PlatformRequestPayload): PlatformSelectionOutcome {
        if (overrideVaultUrl != null) {
            lastLabel = overrideVaultUrl.lastPathComponent ?: "disposable.kdbx"
            return PlatformSelectionOutcome.Selected(
                IosScopedFile(url = overrideVaultUrl, securityScoped = false),
            )
        }
        val rootVc = findTopViewController() ?: return PlatformSelectionOutcome.Failed
        val deferred = CompletableDeferred<NSURL?>()
        val delegate = PickerDelegate { url ->
            deferred.complete(url)
            activeDelegate = null
        }
        activeDelegate = delegate

        val types = when (request.operation) {
            PlatformOperation.FILE_OPEN -> listOf(UTTypeData)
            PlatformOperation.FILE_CREATE -> listOf(UTTypeFolder)
        }
        val picker = UIDocumentPickerViewController(forOpeningContentTypes = types, asCopy = false)
        picker.allowsMultipleSelection = false
        picker.delegate = delegate
        rootVc.presentViewController(picker, animated = true, completion = null)

        val chosen = deferred.await() ?: return PlatformSelectionOutcome.Cancelled
        return when (request.operation) {
            PlatformOperation.FILE_OPEN -> {
                lastLabel = chosen.lastPathComponent ?: "scoped-vault.kdbx"
                PlatformSelectionOutcome.Selected(IosScopedFile(url = chosen, securityScoped = true))
            }
            PlatformOperation.FILE_CREATE -> {
                val stamp = NSDate().timeIntervalSince1970.toLong()
                val targetName = "mykeepass-$stamp.kdbx"
                val fileUrl = chosen.URLByAppendingPathComponent(targetName)
                    ?: return PlatformSelectionOutcome.Failed
                lastLabel = targetName
                PlatformSelectionOutcome.Selected(IosScopedFile(url = fileUrl, securityScoped = true))
            }
        }
    }

    private fun findTopViewController(): UIViewController? {
        val scenes = UIApplication.sharedApplication.connectedScenes
        val windowScene = scenes.firstOrNull { it is UIWindowScene } as? UIWindowScene
        val keyWindow = windowScene?.windows?.firstOrNull { (it as? UIWindow)?.isKeyWindow() == true } as? UIWindow
            ?: windowScene?.windows?.firstOrNull() as? UIWindow
        var top = keyWindow?.rootViewController
        while (top?.presentedViewController != null) {
            top = top.presentedViewController
        }
        return top
    }

    private class PickerDelegate(
        private val onResult: (NSURL?) -> Unit,
    ) : NSObject(), UIDocumentPickerDelegateProtocol {
        override fun documentPicker(
            controller: UIDocumentPickerViewController,
            didPickDocumentsAtURLs: List<*>,
        ) {
            val url = didPickDocumentsAtURLs.firstOrNull() as? NSURL
            onResult(url)
        }

        override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
            onResult(null)
        }
    }
}

/**
 * Entry point invoked by the SwiftUI host in `kmp/ios-app`.
 */
fun MainViewController(): UIViewController = ComposeUIViewController {
    val env = NSProcessInfo.processInfo.environment
    val demoVaultPath = env["MYKEEPASS_DEMO_VAULT_PATH"] as? String
    val demoPassword = env["MYKEEPASS_DEMO_PASSWORD"] as? String
    val demoTheme = (env["MYKEEPASS_DEMO_THEME"] as? String)?.lowercase()
    val demoDark = demoTheme != "light"

    val controller = remember {
        val handler = IosPlatformFileHandler(
            overrideVaultUrl = demoVaultPath?.let { NSURL.fileURLWithPath(it) },
        )
        val client = MyKeePassClient.start(
            platformMainDispatcher = Dispatchers.Main.immediate,
            platformFileHandler = handler,
        )
        VaultAppController(
            client = client,
            mainDispatcher = Dispatchers.Main.immediate,
            initialDarkTheme = demoDark,
            fileLabelProvider = handler::lastSelectedLabel,
            keyfilePicker = null,
        )
    }

    val state by controller.uiState.collectAsState()

    if (demoVaultPath != null && demoPassword != null) {
        LaunchedEffect(state.enginePhase) {
            if (state.enginePhase != EnginePhase.READY) return@LaunchedEffect
            controller.selectVaultFile()
            controller.uiState.first { it.selectedVaultHandle != null }
            controller.updateMasterPassword(demoPassword)
            controller.submitLockedForm()
            controller.uiState.first { it.unlocked != null && !it.unlocked!!.searching }
        }
    }

    MyKeePassApp(
        controller = controller,
        supportsKeyfilePicker = false,
    )
}
