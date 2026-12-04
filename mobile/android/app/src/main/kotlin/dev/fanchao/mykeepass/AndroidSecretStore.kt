package dev.fanchao.mykeepass

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

internal class HardwareKeystoreUnavailable : IllegalStateException("Hardware-backed Android Keystore unavailable")

/** AES-GCM records in private storage, authenticated with their logical name. */
internal class AndroidSecretStore(
    private val context: Context,
    private val biometrics: AndroidBiometrics? = null,
) {
    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val STORE_ALIAS = "mykeepass-secrets-v1"
        const val NONCE_BYTES = 12
        const val TAG_BYTES = 16
        val storeLock = Any()
        val biometricLock = Any()
    }

    private val directory = if (biometrics == null) "secrets" else "biometric-secrets"
    private val lock = if (biometrics == null) storeLock else biometricLock

    fun contains(name: String): Boolean = synchronized(lock) {
        val record = record(name)
        try {
            record.openRead().close()
            true
        } catch (_: FileNotFoundException) {
            if (record.baseFile.exists()) throw IllegalStateException("Secret record unreadable")
            false
        }
    }

    fun get(name: String): ByteArray? = synchronized(lock) {
        val record = record(name)
        val bytes = try {
            record.readFully()
        } catch (error: FileNotFoundException) {
            if (record.baseFile.exists()) throw error
            return null
        }
        check(bytes.size >= NONCE_BYTES + TAG_BYTES)
        val key = keyStore().getKey(alias(name), null) as? SecretKey
            ?: error("Keystore key unavailable")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, bytes, 0, NONCE_BYTES))
        val authorized = authorize(cipher, "Unlock MyKeePass vault")
        authorized.updateAAD(name.toByteArray(Charsets.UTF_8))
        authorized.doFinal(bytes, NONCE_BYTES, bytes.size - NONCE_BYTES)
    }

    fun set(name: String, plaintext: ByteArray) {
        try {
            synchronized(lock) {
                val record = record(name)
                val store = keyStore()
                val alias = alias(name)
                val existing = store.getKey(alias, null) as? SecretKey
                val key = existing ?: generate(alias)
                try {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, key)
                    val authorized = authorize(cipher, "Enable MyKeePass biometric unlock")
                    authorized.updateAAD(name.toByteArray(Charsets.UTF_8))
                    check(authorized.iv.size == NONCE_BYTES)
                    val ciphertext = authorized.iv + authorized.doFinal(plaintext)
                    val stream = record.startWrite()
                    try {
                        stream.write(ciphertext)
                        record.finishWrite(stream)
                    } catch (error: Exception) {
                        record.failWrite(stream)
                        throw error
                    }
                    check(record.readFully().contentEquals(ciphertext))
                } catch (error: Exception) {
                    if (biometrics != null && existing == null && !contains(name)) {
                        store.deleteEntry(alias)
                    }
                    throw error
                }
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun delete(name: String) = synchronized(lock) {
        if (biometrics != null) keyStore().deleteEntry(alias(name))
        record(name).delete()
        check(!contains(name))
    }

    private fun authorize(cipher: Cipher, reason: String): Cipher {
        val gate = biometrics ?: return cipher
        return checkNotNull(gate.authenticate(reason, cipher))
    }

    private fun keyStore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    @Suppress("DEPRECATION") // isInsideSecureHardware on API 26–30
    private fun generate(alias: String): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        ).setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        if (biometrics != null) {
            check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
            builder.setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
        }
        val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .apply { init(builder.build()) }
            .generateKey()
        val info = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE)
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        val hardwareBacked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            info.isInsideSecureHardware
        }
        if (!hardwareBacked) {
            keyStore().deleteEntry(alias)
            throw HardwareKeystoreUnavailable()
        }
        return key
    }

    private fun alias(name: String) =
        if (biometrics == null) STORE_ALIAS else "mykeepass-biometric-v1-${digest(name)}"

    private fun record(name: String) =
        AtomicFile(File(File(context.filesDir, directory), digest(name)))

    private fun digest(name: String): String = MessageDigest.getInstance("SHA-256")
        .digest(name.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
}
