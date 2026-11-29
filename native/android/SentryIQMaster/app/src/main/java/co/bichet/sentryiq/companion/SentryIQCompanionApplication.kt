package co.bichet.sentryiq.companion

import android.app.Application
import co.bichet.sentryiq.master.OwnerBootstrapRuntimeConfiguration
import co.bichet.sentryiq.master.OwnerBootstrapRuntimeConfigurationProvider

/**
 * Explicit fail-closed provider for this unprovisioned companion build.
 *
 * Replace load() only when the owner has supplied and independently reviewed
 * the immutable owner ID, registry signer pins and Android TEE attestation
 * policy through the approved private configuration channel. Never source
 * these values from the bootstrap API or the application host.
 */
class SentryIQCompanionApplication : Application(), OwnerBootstrapRuntimeConfigurationProvider {
    override fun load(): OwnerBootstrapRuntimeConfiguration? = null

    override fun identityContinuityStatus() = co.bichet.sentryiq.master.IdentityContinuityStatus.UNKNOWN
}
