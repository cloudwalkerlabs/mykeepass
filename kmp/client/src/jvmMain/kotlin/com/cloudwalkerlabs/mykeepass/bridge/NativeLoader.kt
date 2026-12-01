package com.cloudwalkerlabs.mykeepass.bridge

import com.cloudwalkerlabs.mykeepass.protocol.MyKeePassTransportException
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Loads `libmykeepass_bridge` on Desktop JVM from the packaged JAR resource
 * (`META-INF/native/<os>-<arch>/<libname>`) or an explicit path override.
 */
object DesktopNativeLoader {
    private val loaded = AtomicBoolean(false)

    @Volatile
    var loadedFromPackagedResource: Boolean = false
        private set

    fun ensureLoaded() {
        if (loaded.get()) return
        synchronized(this) {
            if (loaded.get()) return
            val explicitPath = System.getProperty("mykeepass.nativeLibraryPath")
                ?.takeIf { it.isNotBlank() }
            if (explicitPath != null) {
                System.load(File(explicitPath).absolutePath)
                loadedFromPackagedResource = false
                loaded.set(true)
                return
            }

            val resourcePath = packagedResourcePath()
            val stream = DesktopNativeLoader::class.java.classLoader
                ?.getResourceAsStream(resourcePath)
                ?: throw MyKeePassTransportException(
                    MyKeePassTransportException.Reason.BRIDGE_UNAVAILABLE,
                    "packaged native bridge resource missing: $resourcePath",
                )

            val tempDir = createPrivateTempDir()
            val libFile = tempDir.resolve(sharedLibName()).toFile()
            stream.use { input ->
                Files.copy(input, libFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            libFile.deleteOnExit()
            tempDir.toFile().deleteOnExit()

            System.load(libFile.absolutePath)
            loadedFromPackagedResource = true
            loaded.set(true)
        }
    }

    internal fun packagedResourcePath(): String =
        "META-INF/native/${platformTag()}/${sharedLibName()}"

    private fun platformTag(): String {
        val os = System.getProperty("os.name").lowercase(Locale.ROOT)
        val arch = System.getProperty("os.arch").lowercase(Locale.ROOT)
        val osTag = when {
            os.contains("mac") -> "macos"
            os.contains("win") -> "windows"
            else -> "linux"
        }
        val archTag = when {
            arch.contains("aarch64") || arch.contains("arm64") -> "aarch64"
            else -> "x86_64"
        }
        return "$osTag-$archTag"
    }

    private fun sharedLibName(): String {
        val os = System.getProperty("os.name").lowercase(Locale.ROOT)
        return when {
            os.contains("mac") -> "libmykeepass_bridge.dylib"
            os.contains("win") -> "mykeepass_bridge.dll"
            else -> "libmykeepass_bridge.so"
        }
    }

    private fun createPrivateTempDir() = try {
        Files.createTempDirectory(
            "mykeepass-native-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
        )
    } catch (_: UnsupportedOperationException) {
        Files.createTempDirectory("mykeepass-native-")
    }
}

internal actual fun ensureJniLibraryLoaded() {
    DesktopNativeLoader.ensureLoaded()
}
