package dev.fanchao.mykeepass

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.util.UUID

@RequiresApi(34)
class PasskeyProviderService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) return
        val response = BeginCreateCredentialResponse.Builder()
        if (request.type == PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL) {
            response.addCreateEntry(
                CreateEntry.Builder(getString(R.string.app_name), selection(PasskeyActivity.CREATE))
                    .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .build(),
            )
        }
        callback.onResult(response.build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) return
        val response = BeginGetCredentialResponse.Builder()
        // Until the user unlocks, the picker sees a single generic entry per
        // request option and receives no vault or account metadata.
        for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
            response.addCredentialEntry(
                PublicKeyCredentialEntry.Builder(
                    this,
                    getString(R.string.passkey_unlock),
                    selection(PasskeyActivity.GET),
                    option,
                ).setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher)).build(),
            )
        }
        callback.onResult(response.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Every operation unlocks and drops its own vault.
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }

    private fun selection(action: String): PendingIntent {
        val intent = Intent(this, PasskeyActivity::class.java)
            .setAction(action)
            .setData(Uri.fromParts("mykeepass-passkey", UUID.randomUUID().toString(), null))
        return PendingIntent.getActivity(
            this, 0, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT,
        )
    }
}
