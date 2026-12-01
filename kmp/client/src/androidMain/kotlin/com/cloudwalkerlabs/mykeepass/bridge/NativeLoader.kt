package com.cloudwalkerlabs.mykeepass.bridge

import java.util.concurrent.atomic.AtomicBoolean

internal actual fun ensureJniLibraryLoaded() {
    AndroidNativeLoader.ensureLoaded()
}

object AndroidNativeLoader {
    private val loaded = AtomicBoolean(false)

    fun ensureLoaded() {
        if (loaded.compareAndSet(false, true)) {
            System.loadLibrary("mykeepass_bridge")
        }
    }
}
