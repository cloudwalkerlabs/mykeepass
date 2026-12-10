package dev.fanchao.mykeepass

import android.util.Base64
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

@RequiresApi(34)
internal object PasskeyCaller {
    // Release certificate fingerprints from Google's published privileged app allowlist.
    // https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
    private const val BROWSERS = """
        {"apps":[
          {"type":"android","info":{"package_name":"com.android.chrome","signatures":[
            {"build":"release","cert_fingerprint_sha256":"F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"}
          ]}},
          {"type":"android","info":{"package_name":"org.mozilla.firefox","signatures":[
            {"build":"release","cert_fingerprint_sha256":"A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"}
          ]}}
        ]}
    """
    private val domain = Regex("(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}", RegexOption.IGNORE_CASE)

    data class Origin(val rpScope: String, val clientOrigin: String, val androidApp: JSONObject? = null)

    fun identify(caller: CallingAppInfo, rpId: String): Origin {
        if (caller.isOriginPopulated()) {
            val origin = runCatching { caller.getOrigin(BROWSERS) }.getOrNull()
                ?: throw SecurityException("This browser is not authorized to supply a passkey origin.")
            return Origin(origin, origin)
        }

        require(domain.matches(rpId)) { "Invalid passkey domain." }
        val signing = caller.signingInfo
        require(!signing.hasMultipleSigners()) { "This app's signing identity is unsupported." }
        val current = signing.apkContentsSigners.singleOrNull()
            ?: throw SecurityException("This app has no signing identity.")
        val currentHash = digest(current.toByteArray())
        val fingerprints = signing.signingCertificateHistory.orEmpty()
            .map { digest(it.toByteArray()).toFingerprint() }.toSet() + currentHash.toFingerprint()
        val encoded = Base64.encodeToString(currentHash, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val identity = JSONObject()
            .put("package", caller.packageName)
            .put("fingerprints", JSONArray(fingerprints.toList()))
        return Origin("https://$rpId", "android:apk-key-hash:$encoded", identity)
    }

    private fun digest(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun ByteArray.toFingerprint(): String = joinToString(":") { "%02X".format(it) }
}
