package com.cloudwalkerlabs.mykeepass

import com.cloudwalkerlabs.mykeepass.bridge.DesktopNativeLoader
import com.cloudwalkerlabs.mykeepass.bridge.LiveBridgeCounts
import com.cloudwalkerlabs.mykeepass.bridge.PlatformNativeBridge
import com.cloudwalkerlabs.mykeepass.client.MyKeePassClient
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.file.Files
import java.util.jar.JarFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Isolated entry point executed inside a fresh child JVM whose classpath contains
 * ONLY the packaged `client-jvm.jar` and runtime dependencies (no Gradle resource
 * directories, no `java.library.path` pointing to `target/`).
 */
object PackagedArtifactChildMain {
    @JvmStatic
    fun main(args: Array<String>) {
        runBlocking {
            DesktopNativeLoader.ensureLoaded()
            check(DesktopNativeLoader.loadedFromPackagedResource) {
                "expected native bridge to load from packaged JAR resource"
            }
            val client = MyKeePassClient.start()
            try {
                val neg = client.negotiate()
                check(neg.version == 1) { "expected protocol v1" }
                val status = client.status()
                check(status.state.name == "LOCKED") { "expected locked initial state" }
                val stopped = client.shutdownAndDestroy()
                check(stopped.state == "stopped") { "expected stopped shutdown" }
            } finally {
                client.close()
            }
            val counts = PlatformNativeBridge.liveCounts()
            check(counts == LiveBridgeCounts(0, 0, 0)) {
                "expected zero live handles, got $counts"
            }
            println("PACKAGED_JAR_BRIDGE_OK")
        }
    }
}

class PackagedArtifactTest {
    @Test
    fun loadsNativeBridgeFromPackagedJarInFreshJvmProcess() {
        val jarPath = System.getProperty("mykeepass.packagedJar")
            ?: error("mykeepass.packagedJar system property not set")
        val runtimeClasspath = System.getProperty("mykeepass.runtimeClasspath")
            ?: error("mykeepass.runtimeClasspath system property not set")
        val jarFile = File(jarPath)
        assertTrue(jarFile.isFile, "packaged JAR missing at $jarPath")

        // Verify the packaged JAR itself contains the host shared library resource.
        val expectedEntry = DesktopNativeLoader.packagedResourcePath()
        JarFile(jarFile).use { jar ->
            assertTrue(
                jar.getJarEntry(expectedEntry) != null,
                "packaged JAR missing native entry $expectedEntry",
            )
        }

        // Copy only PackagedArtifactChildMain*.class into a clean temp dir so the child JVM
        // cannot fall back to Gradle build/processedResources.
        val runnerDir = Files.createTempDirectory("mykeepass-jar-runner-").toFile()
        try {
            val pkgRel = "com/cloudwalkerlabs/mykeepass"
            val srcDir = File(
                PackagedArtifactChildMain::class.java.protectionDomain.codeSource.location.toURI(),
            ).resolve(pkgRel)
            val dstDir = runnerDir.resolve(pkgRel).apply { mkdirs() }
            srcDir.listFiles { _, name -> name.startsWith("PackagedArtifactChildMain") && name.endsWith(".class") }
                ?.forEach { it.copyTo(dstDir.resolve(it.name), overwrite = true) }

            val javaBin = File(System.getProperty("java.home"), "bin/java").absolutePath
            val cp = listOf(jarFile.absolutePath, runnerDir.absolutePath, runtimeClasspath)
                .joinToString(File.pathSeparator)

            val process = ProcessBuilder(
                javaBin,
                "-cp",
                cp,
                "com.cloudwalkerlabs.mykeepass.PackagedArtifactChildMain",
            )
                .redirectErrorStream(true)
                .start()

            val output = process.inputStream.bufferedReader().readText()
            val exitCode = process.waitFor()
            assertEquals(0, exitCode, "child JVM failed ($exitCode):\n$output")
            assertTrue(output.contains("PACKAGED_JAR_BRIDGE_OK"), "missing marker in:\n$output")
        } finally {
            runnerDir.deleteRecursively()
        }
    }
}
