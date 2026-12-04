package dev.fanchao.mykeepass

import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import javax.crypto.Cipher

internal class AndroidBiometrics(private val activity: MainActivity) {
    private var current: CancellationSignal? = null

    fun available(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            activity.getSystemService(BiometricManager::class.java)
                .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    fun authenticate(reason: String, cipher: Cipher? = null): Cipher? {
        check(Looper.myLooper() != Looper.getMainLooper())
        check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && available())
        val result = CompletableFuture<Cipher?>()
        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed || current != null) {
                result.completeExceptionally(CancellationException())
                return@runOnUiThread
            }
            val signal = CancellationSignal()
            current = signal
            signal.setOnCancelListener { result.completeExceptionally(CancellationException()) }
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(auth: BiometricPrompt.AuthenticationResult) {
                    if (current !== signal) return
                    current = null
                    result.complete(auth.cryptoObject?.cipher)
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    if (current !== signal) return
                    current = null
                    val error = when (code) {
                        BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
                        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED -> CancellationException()
                        else -> IllegalStateException("Biometric authentication unavailable")
                    }
                    result.completeExceptionally(error)
                }
            }
            try {
                val prompt = BiometricPrompt.Builder(activity)
                    .setTitle(reason)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButton(activity.getString(android.R.string.cancel), activity.mainExecutor) { _, _ ->
                        cancel()
                    }
                    .build()
                if (cipher == null) {
                    prompt.authenticate(signal, activity.mainExecutor, callback)
                } else {
                    prompt.authenticate(BiometricPrompt.CryptoObject(cipher), signal, activity.mainExecutor, callback)
                }
            } catch (error: Exception) {
                current = null
                result.completeExceptionally(error)
            }
        }
        return try {
            result.get()
        } catch (error: ExecutionException) {
            throw error.cause ?: error
        } catch (error: InterruptedException) {
            activity.runOnUiThread { if (!result.isDone) cancel() }
            Thread.currentThread().interrupt()
            throw CancellationException()
        }
    }

    fun cancel() {
        val signal = current
        current = null
        signal?.cancel()
    }
}
