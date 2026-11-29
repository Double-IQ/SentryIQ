package co.bichet.sentryiq.master

import android.app.AlertDialog
import androidx.fragment.app.FragmentActivity
import java.net.CookieManager
import java.net.URL
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor

/**
 * App-facing composition of independently provisioned configuration, existing
 * hardware identity, verified candidate extraction, explicit root selection,
 * native fingerprint approval and server-receipt-gated trust persistence.
 *
 * This controller never creates master keys. The consuming Application must
 * implement OwnerBootstrapRuntimeConfigurationProvider; a missing provider or
 * null configuration is a hard stop.
 */
class OwnerBootstrapFlowController(
    private val baseUrl: URL,
    private val cookies: CookieManager,
    private val configurationProvider: OwnerBootstrapRuntimeConfigurationProvider,
    private val executor: Executor
) {
    fun start(
        activity: FragmentActivity,
        onStatus: (String) -> Unit,
        onComplete: (Result<OwnerBootstrapHttpClient.VerifiedBootstrapState>) -> Unit
    ) {
        val configuration = try {
            configurationProvider.load()
                ?: throw IllegalStateException("Owner bootstrap is not provisioned; no independent trust configuration is available.")
        } catch (error: Throwable) {
            onStatus(error.message ?: "Owner bootstrap configuration is unavailable.")
            onComplete(Result.failure(error))
            return
        }

        val trustStore = try {
            configuration.createTrustStateStore(activity.applicationContext)
        } catch (error: Throwable) {
            onStatus("Could not initialize the protected trust store.")
            onComplete(Result.failure(error))
            return
        }
        val keyStore = configuration.createMasterKeyStore()
        val publicKeySet = try {
            // Read-only: missing or partial identity enters recovery. Never create keys here.
            keyStore.loadExisting()
        } catch (error: Throwable) {
            onStatus("Existing hardware-backed master identity is unavailable. Recovery or owner setup is required.")
            onComplete(Result.failure(error))
            return
        }
        val localKeysetDigest = publicKeySet.deviceKeysetDigest
        if (!localKeysetDigest.matches(Regex("^[a-f0-9]{64}$"))) {
            val error = IllegalStateException("Existing master keyset digest is invalid.")
            onStatus(error.message!!)
            onComplete(Result.failure(error))
            return
        }

        val client = try {
            OwnerBootstrapHttpClient(baseUrl, cookies)
        } catch (error: Throwable) {
            onStatus("Bootstrap transport configuration is invalid.")
            onComplete(Result.failure(error))
            return
        }
        val orchestrator = OwnerBootstrapOrchestrator(client, trustStore)
        onStatus("Verifying the signed registry anchor and TUF metadata…")
        executor.execute {
            val result = try {
                orchestrator.begin()
            } catch (error: Throwable) {
                activity.runOnUiThread {
                    onStatus("Bootstrap verification failed. No trust state was changed.")
                    onComplete(Result.failure(error))
                }
                return@execute
            }
            when (result) {
                is OwnerBootstrapOrchestrator.StartResult.AlreadyTrusted -> {
                    val acceptedKeysetDigest = try {
                        OwnerBootstrapApprovalContext.masterKeysetDigestFromCanonicalBundle(
                            result.state.trustState.bundle
                        )
                    } catch (error: Throwable) {
                        activity.runOnUiThread {
                            onStatus("Accepted trust state does not contain a valid master keyset.")
                            onComplete(Result.failure(error))
                        }
                        return@execute
                    }
                    if (!acceptedKeysetDigest.equals(localKeysetDigest, ignoreCase = true)) {
                        val error = IllegalStateException("Accepted trust bundle does not match this device's existing master identity; recovery is required.")
                        activity.runOnUiThread {
                            onStatus("Master identity and accepted trust state do not match. Bootstrap is suspended.")
                            onComplete(Result.failure(error))
                        }
                        return@execute
                    }
                    activity.runOnUiThread {
                        onStatus("This exact trust bundle and master identity are accepted and protected locally.")
                        onComplete(Result.success(result.state))
                    }
                }
                is OwnerBootstrapOrchestrator.StartResult.AwaitingOwnerApproval -> {
                    val rootIds = try {
                        OwnerBootstrapApprovalContext.availableReleaseRootKeyIds(result.prepared)
                    } catch (error: Throwable) {
                        activity.runOnUiThread {
                            onStatus("No eligible release root could be extracted from the verified bundle.")
                            onComplete(Result.failure(error))
                        }
                        return@execute
                    }
                    activity.runOnUiThread {
                        if (activity.isFinishing || activity.isDestroyed) {
                            onComplete(Result.failure(CancellationException("Approval screen is no longer available.")))
                            return@runOnUiThread
                        }
                        AlertDialog.Builder(activity)
                            .setTitle("Choose release root")
                            .setMessage("Select the exact release-authorisation key to compare with your independent fingerprint record.")
                            .setItems(rootIds.toTypedArray()) { _, selected ->
                                val rootId = rootIds[selected]
                                val context = try {
                                    OwnerBootstrapApprovalContext.fromVerifiedCandidate(result.prepared, rootId)
                                } catch (error: Throwable) {
                                    onStatus("Selected release-root context is invalid.")
                                    onComplete(Result.failure(error))
                                    return@setItems
                                }
                                if (!context.deviceKeysetDigest.equals(localKeysetDigest, ignoreCase = true)) {
                                    val error = IllegalStateException("Candidate bundle master keyset does not match this device's existing master identity.")
                                    onStatus(error.message!!)
                                    onComplete(Result.failure(error))
                                    return@setItems
                                }
                                onStatus("Compare the complete trust-bundle and root fingerprints with your independent records.")
                                OwnerFingerprintApprovalPrompt(keyStore).present(
                                    activity = activity,
                                    details = context.rootDetails,
                                    canonicalBundle = context.canonicalBundle,
                                    ownerIdentifier = context.ownerIdentifier,
                                    deviceKeysetDigest = context.deviceKeysetDigest,
                                    purpose = result.challenge.purpose,
                                    challenge = result.challenge.bytes,
                                    expiresAt = result.challenge.expiresAt,
                                    verifiedState = result.prepared,
                                    onApproved = { proof ->
                                        onStatus("Submitting the hardware-backed owner approval…")
                                        executor.execute {
                                            try {
                                                val verified = orchestrator.complete(result, proof)
                                                activity.runOnUiThread {
                                                    onStatus("Owner approval accepted; protected trust state committed.")
                                                    onComplete(Result.success(verified))
                                                }
                                            } catch (error: Throwable) {
                                                activity.runOnUiThread {
                                                    onStatus("Owner approval was not accepted. Protected trust state was not advanced.")
                                                    onComplete(Result.failure(error))
                                                }
                                            }
                                        }
                                    },
                                    onCancelled = {
                                        onStatus("Owner approval cancelled. No trust state was changed.")
                                        onComplete(Result.failure(CancellationException("Owner cancelled bootstrap approval.")))
                                    },
                                    onError = { error ->
                                        onStatus("Owner fingerprint or hardware approval failed. No trust state was changed.")
                                        onComplete(Result.failure(error))
                                    }
                                )
                            }
                            .setOnCancelListener {
                                onStatus("Release-root selection cancelled. No trust state was changed.")
                                onComplete(Result.failure(CancellationException("Owner cancelled release-root selection.")))
                            }
                            .show()
                    }
                }
            }
        }
    }
}
