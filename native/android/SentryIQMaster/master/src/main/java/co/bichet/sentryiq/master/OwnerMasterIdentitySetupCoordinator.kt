package co.bichet.sentryiq.master

import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/**
 * Explicit owner-start master identity ceremony.
 *
 * The app calls issueConfirmationTokenAfterOwnerAction() only from the positive
 * action of its native owner-confirmation UI, then immediately passes the
 * returned process-local token to createAfterOwnerConfirmation(). Tokens expire
 * after 60 seconds, are bound to this exact setup intent, and are single-use.
 */
class OwnerMasterIdentitySetupCoordinator(
    private val keyStore: AndroidKeystoreMasterKeyStore
) {
    data class ConfirmationToken internal constructor(
        internal val nonce: String,
        internal val intent: String,
        internal val expiresAtEpochSeconds: Long
    )

    class SetupException(message: String) : Exception(message)

    private val issuedTokens = ConcurrentHashMap<String, Long>()

    fun inspectIdentity(): MasterKeysetStatus = keyStore.lifecycleKeysetStatus()

    fun loadIdentity(): AndroidKeystoreMasterKeyStore.PublicKeySet = keyStore.loadExisting()

    /** Call only from the explicit positive action in the native owner confirmation dialog. */
    fun issueConfirmationTokenAfterOwnerAction(): ConfirmationToken =
        issueConfirmationToken(System.currentTimeMillis() / 1000L)

    internal fun issueConfirmationToken(nowEpochSeconds: Long): ConfirmationToken {
        val nonceBytes = ByteArray(32).also(SecureRandom()::nextBytes)
        val nonce = nonceBytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val expiry = nowEpochSeconds + TOKEN_LIFETIME_SECONDS
        issuedTokens[nonce] = expiry
        return ConfirmationToken(nonce, SETUP_INTENT, expiry)
    }

    /**
     * Consumes the one-shot owner token before any operation. Continuity must
     * independently establish a never-initialised device and protected trust
     * storage must be empty. Otherwise creation is forbidden.
     */
    fun createAfterOwnerConfirmation(
        token: ConfirmationToken,
        identityContinuity: IdentityContinuityStatus,
        trustStateStore: ProtectedTrustStateStore,
    ): AndroidKeystoreMasterKeyStore.PublicKeySet {
        consumeConfirmationToken(token, System.currentTimeMillis() / 1000L)

        validateIdentityContinuity(identityContinuity)
        if (trustStateStore.hasStoredStateMaterial()) {
            throw SetupException("Protected trust material already exists; master identity replacement is forbidden.")
        }
        validateKeysetStatusBeforeCreation(keyStore.lifecycleKeysetStatus())
        return keyStore.createInitialMasterKeyset()
    }

    /** Shared pure gate keeps complete and incomplete identities out of first-run creation. */
    internal fun validateKeysetStatusBeforeCreation(status: MasterKeysetStatus) {
        when (status) {
            MasterKeysetStatus.ABSENT -> Unit
            MasterKeysetStatus.COMPLETE ->
                throw SetupException("Master identity already exists; first-run creation is forbidden.")
            MasterKeysetStatus.INCOMPLETE ->
                throw SetupException("Master identity is incomplete; recovery is required.")
        }
    }

    /** Shared gate lets unit tests exercise the positive path without creating hardware keys. */
    internal fun validateIdentityContinuity(identityContinuity: IdentityContinuityStatus) {
        if (identityContinuity != IdentityContinuityStatus.NEVER_INITIALIZED) {
            throw SetupException("Identity continuity does not prove a never-initialised device; recovery is required.")
        }
    }

    internal fun consumeConfirmationToken(
        token: ConfirmationToken,
        nowEpochSeconds: Long
    ) {
        val issuedExpiry = issuedTokens.remove(token.nonce)
            ?: throw SetupException("Owner setup confirmation is missing, expired or already consumed.")
        if (token.intent != SETUP_INTENT ||
            token.expiresAtEpochSeconds != issuedExpiry ||
            nowEpochSeconds >= issuedExpiry) {
            throw SetupException("Owner setup confirmation is invalid or expired.")
        }
    }
    companion object {
        private const val TOKEN_LIFETIME_SECONDS = 60L
        private const val SETUP_INTENT = "SENTRYIQ-MASTER-IDENTITY-SETUP-V1"
    }
}
