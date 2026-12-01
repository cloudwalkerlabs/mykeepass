package com.cloudwalkerlabs.mykeepass.desktop

import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import com.cloudwalkerlabs.mykeepass.ui.MyKeePassApp
import com.cloudwalkerlabs.mykeepass.ui.state.EnginePhase
import com.cloudwalkerlabs.mykeepass.ui.state.VaultAppController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.swing.Swing
import java.nio.file.Path
import kotlin.system.exitProcess

private data class DesktopLaunchConfig(
    val darkTheme: Boolean = true,
    val widthDp: Int = 1180,
    val heightDp: Int = 760,
    val disposableVaultPath: Path? = null,
    val passwordEnvVar: String? = null,
    val exitAfterFirstFrame: Boolean = false,
    val benchmarkSteadyVault: Boolean = false,
    val benchmarkIdleSeconds: Int = 30,
)

private fun parseArgs(args: Array<String>): DesktopLaunchConfig {
    var config = DesktopLaunchConfig()
    var i = 0
    while (i < args.size) {
        when (args[i]) {
            "--theme" -> if (i + 1 < args.size) {
                config = config.copy(darkTheme = args[++i].lowercase() != "light")
            }
            "--width" -> if (i + 1 < args.size) {
                config = config.copy(widthDp = args[++i].toIntOrNull() ?: config.widthDp)
            }
            "--height" -> if (i + 1 < args.size) {
                config = config.copy(heightDp = args[++i].toIntOrNull() ?: config.heightDp)
            }
            "--vault" -> if (i + 1 < args.size) {
                config = config.copy(disposableVaultPath = Path.of(args[++i]))
            }
            "--password-env" -> if (i + 1 < args.size) {
                config = config.copy(passwordEnvVar = args[++i])
            }
            "--benchmark-exit-after-ready" -> {
                config = config.copy(exitAfterFirstFrame = true)
            }
            "--benchmark-steady" -> {
                config = config.copy(benchmarkSteadyVault = true)
            }
            "--benchmark-idle-seconds" -> if (i + 1 < args.size) {
                config = config.copy(benchmarkIdleSeconds = args[++i].toIntOrNull() ?: 30)
            }
        }
        i++
    }
    return config
}

fun main(args: Array<String>) {
    val processStartNs = System.nanoTime()
    val config = parseArgs(args)
    val fileHandler = DesktopPlatformFileHandler(overrideVaultPath = config.disposableVaultPath)

    application {
        val controller = remember {
            val client = MyKeePassClient.start(
                platformMainDispatcher = Dispatchers.Swing,
                platformFileHandler = fileHandler,
            )
            VaultAppController(
                client = client,
                mainDispatcher = Dispatchers.Swing,
                initialDarkTheme = config.darkTheme,
                fileLabelProvider = fileHandler::lastSelectedLabel,
                keyfilePicker = fileHandler::pickKeyfile,
            )
        }

        val state by controller.uiState.collectAsState()
        val windowState = rememberWindowState(
            size = DpSize(config.widthDp.dp, config.heightDp.dp),
        )

        // Optional isolated automation hook for disposable demo/benchmark runs.
        LaunchedEffect(state.enginePhase) {
            if (state.enginePhase != EnginePhase.READY) return@LaunchedEffect

            if (config.exitAfterFirstFrame) {
                // Wait one frame pass so Compose has laid out & rendered the usable unlock screen.
                delay(16)
                val elapsedMs = (System.nanoTime() - processStartNs) / 1_000_000.0
                println("M3_COMPOSE_READY_MS=%.3f".format(elapsedMs))
                System.out.flush()
                controller.shutdownAndClose()
                exitApplication()
                return@LaunchedEffect
            }

            if (config.disposableVaultPath != null && config.passwordEnvVar != null) {
                val password = System.getenv(config.passwordEnvVar) ?: ""
                controller.selectVaultFile()
                controller.uiState.first { it.selectedVaultHandle != null }
                controller.updateMasterPassword(password)
                val unlockStartNs = System.nanoTime()
                controller.submitLockedForm()
                controller.uiState.first { it.unlocked != null && !it.unlocked!!.searching }
                val unlockMs = (System.nanoTime() - unlockStartNs) / 1_000_000.0

                if (config.benchmarkSteadyVault) {
                    println("M3_COMPOSE_UNLOCK_MS=%.3f".format(unlockMs))
                    // Measure 50 input-to-visible changed-query searches through the live UI state.
                    val searchSamples = mutableListOf<Double>()
                    for (idx in 0 until 50) {
                        val query = "Item %05d".format(idx)
                        val t0 = System.nanoTime()
                        controller.updateSearchQuery(query)
                        controller.uiState.first { s ->
                            val u = s.unlocked
                            u != null && !u.searching && u.entries.size == 1 && u.entries[0].title == query
                        }
                        searchSamples += (System.nanoTime() - t0) / 1_000_000.0
                    }
                    searchSamples.sort()
                    val median = searchSamples[searchSamples.size / 2]
                    val p95 = searchSamples[((searchSamples.size * 95 + 99) / 100 - 1).coerceAtLeast(0)]
                    println("M3_COMPOSE_INPUT_TO_VISIBLE_SEARCH_MS n=50 median=%.3f p95=%.3f".format(median, p95))
                    controller.updateSearchQuery("")
                    controller.uiState.first { s -> s.unlocked?.searching == false }
                    println("M3_COMPOSE_UNLOCKED_STEADY_BEGIN")
                    System.out.flush()
                    delay(config.benchmarkIdleSeconds * 1_000L)
                    println("M3_COMPOSE_UNLOCKED_STEADY_END")
                    controller.lockVault()
                    controller.uiState.first { it.unlocked == null && !it.isBusy }
                    println("M3_COMPOSE_LOCKED_STEADY_BEGIN")
                    System.out.flush()
                    delay(config.benchmarkIdleSeconds * 1_000L)
                    println("M3_COMPOSE_LOCKED_STEADY_END")
                    System.out.flush()
                    controller.shutdownAndClose()
                    exitApplication()
                }
            }
        }

        Window(
            onCloseRequest = {
                runBlocking { controller.shutdownAndClose() }
                exitApplication()
            },
            state = windowState,
            title = "MyKeePass (Compose M3)",
        ) {
            MyKeePassApp(
                controller = controller,
                supportsKeyfilePicker = true,
            )
        }
    }
    exitProcess(0)
}
