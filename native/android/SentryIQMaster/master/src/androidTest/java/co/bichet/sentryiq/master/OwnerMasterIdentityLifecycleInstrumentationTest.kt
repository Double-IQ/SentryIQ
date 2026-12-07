package co.bichet.sentryiq.master

import android.content.Context
import android.content.ContextWrapper
import android.app.KeyguardManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyStore
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator

class OwnerMasterIdentityLifecycleInstrumentationTest {
    @Test
    fun reservationAttestationChallengeMustBeExactly32Bytes() {
        val prefix = "sentryiq.challenge-test.${System.nanoTime()}"
        val store = AndroidKeystoreMasterKeyStore(
            aliasPrefix = prefix,
            teeAttestationPolicy = { _, _, _ -> true }
        )
        assertThrows(AndroidKeystoreMasterKeyStore.StoreException.InvalidKey::class.java) {
            store.createInitialMasterKeyset(ByteArray(31))
        }
        assertEquals(MasterKeysetStatus.ABSENT, store.lifecycleKeysetStatus())
    }

    private val context: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun setupMarkerMakesIdentityIncompleteAndBlocksKeyOperations() {
        val prefix = "sentryiq.lifecycle-test.${System.nanoTime()}"
        val markerAlias = "$prefix.identity-setup-in-progress.v1"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
                "AndroidKeyStore"
            )
            generator.init(
                KeyGenParameterSpec.Builder(
                    markerAlias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                ).setKeySize(256).setDigests(KeyProperties.DIGEST_SHA256).build()
            )
            generator.generateKey()

            val store = AndroidKeystoreMasterKeyStore(
                aliasPrefix = prefix,
                teeAttestationPolicy = { _, _, _ -> false }
            )
            assertEquals(MasterKeysetStatus.INCOMPLETE, store.lifecycleKeysetStatus())
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.loadExisting()
            }
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.createInitialMasterKeyset(ByteArray(32))
            }
            // A rejected retry must preserve the marker across store reconstruction.
            val reconstructedStore = AndroidKeystoreMasterKeyStore(
                aliasPrefix = prefix,
                teeAttestationPolicy = { _, _, _ -> false }
            )
            assertEquals(MasterKeysetStatus.INCOMPLETE, reconstructedStore.lifecycleKeysetStatus())
            assertTrue(keyStore.containsAlias(markerAlias))
            assertFalse(keyStore.containsAlias("$prefix.signing.v1"))
            assertFalse(keyStore.containsAlias("$prefix.agreement.v1"))
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                reconstructedStore.createInitialMasterKeyset(ByteArray(32))
            }
            assertEquals(MasterKeysetStatus.INCOMPLETE, reconstructedStore.lifecycleKeysetStatus())
            assertTrue(keyStore.containsAlias(markerAlias))
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.beginSigningOperation(byteArrayOf(1))
            }
            val peer = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec("secp256r1"))
            }.generateKeyPair()
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.deriveKey(peer.public.encoded, byteArrayOf(), byteArrayOf())
            }
        } finally {
            keyStore.deleteEntry(markerAlias)
            keyStore.deleteEntry("$prefix.signing.v1")
            keyStore.deleteEntry("$prefix.agreement.v1")
        }
    }

    @Test
    fun failureImmediatelyAfterMarkerPersistenceLeavesRecoveryMarker() {
        val prefix = "sentryiq.marker-failure-test.${System.nanoTime()}"
        val markerAlias = "$prefix.identity-setup-in-progress.v1"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val store = AndroidKeystoreMasterKeyStore(
                aliasPrefix = prefix,
                teeAttestationPolicy = { _, _, _ -> true },
                beforeFirstKeyGeneration = {
                    throw IllegalStateException("injected failure before first key generation")
                },
                testOnly = Unit
            )
            assertThrows(IllegalStateException::class.java) {
                store.createInitialMasterKeyset(ByteArray(32))
            }

            // Failure occurred after marker persistence but before either key
            // alias existed. The marker must still prevent a fresh first-run retry.
            assertTrue(keyStore.containsAlias(markerAlias))
            assertFalse(keyStore.containsAlias("$prefix.signing.v1"))
            assertFalse(keyStore.containsAlias("$prefix.agreement.v1"))
            assertEquals(MasterKeysetStatus.INCOMPLETE, store.lifecycleKeysetStatus())
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.createInitialMasterKeyset(ByteArray(32))
            }
        } finally {
            keyStore.deleteEntry(markerAlias)
            keyStore.deleteEntry("$prefix.signing.v1")
            keyStore.deleteEntry("$prefix.agreement.v1")
        }
    }

    @Test
    fun anyExistingOrCorruptTrustStatePathBlocksFirstRun() {
        val isolatedDirectory = File(context.cacheDir, "identity-lifecycle-${System.nanoTime()}").apply { mkdirs() }
        val isolatedContext = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this
            override fun getNoBackupFilesDir(): File = isolatedDirectory
        }
        val path = File(isolatedDirectory, "sentryiq-trust-state-v1.bin")
        val store = ProtectedTrustStateStore(
            isolatedContext,
            expectedOwnerId = "lifecycle-test-owner",
            trustedSignerKeys = emptyList()
        )
        try {
            path.delete()
            assertFalse(store.hasStoredStateMaterial())

            path.writeBytes(byteArrayOf(0x53, 0x49, 0x51))
            // Even malformed bytes count as existing identity/trust history and block first run.
            assertTrue(store.hasStoredStateMaterial())
        } finally {
            path.delete()
            isolatedDirectory.deleteRecursively()
        }
    }

    @Test
    fun unknownIdentityContinuityBlocksFirstRunBeforeKeyGeneration() {
        val isolatedDirectory = File(context.cacheDir, "identity-continuity-${System.nanoTime()}").apply { mkdirs() }
        val isolatedContext = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this
            override fun getNoBackupFilesDir(): File = isolatedDirectory
        }
        val trustStore = ProtectedTrustStateStore(
            isolatedContext,
            expectedOwnerId = "lifecycle-test-owner",
            trustedSignerKeys = emptyList()
        )
        val keyStore = AndroidKeystoreMasterKeyStore(
            aliasPrefix = "sentryiq.continuity-test.${System.nanoTime()}",
            teeAttestationPolicy = { _, _, _ -> false }
        )
        try {
            val coordinator = OwnerMasterIdentitySetupCoordinator(keyStore)
            val token = coordinator.issueConfirmationTokenAfterOwnerAction()
            val failure = assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
                coordinator.createAfterOwnerConfirmation(
                    token,
                    IdentityContinuityStatus.UNKNOWN,
                    trustStore,
                    ByteArray(32)
                )
            }
            assertTrue(failure.message.orEmpty().contains("continuity"))
            assertEquals(MasterKeysetStatus.ABSENT, keyStore.lifecycleKeysetStatus())

            val priorCoordinator = OwnerMasterIdentitySetupCoordinator(keyStore)
            val priorToken = priorCoordinator.issueConfirmationTokenAfterOwnerAction()
            val priorFailure = assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
                priorCoordinator.createAfterOwnerConfirmation(
                    priorToken,
                    IdentityContinuityStatus.PREVIOUSLY_INITIALIZED,
                    trustStore,
                    ByteArray(32)
                )
            }
            assertTrue(priorFailure.message.orEmpty().contains("continuity"))
            assertEquals(MasterKeysetStatus.ABSENT, keyStore.lifecycleKeysetStatus())
        } finally {
            isolatedDirectory.deleteRecursively()
        }
    }

    @Test
    fun corruptTrustStateBlocksFirstRunBeforeKeyGeneration() {
        val isolatedDirectory = File(context.cacheDir, "identity-trust-test-${System.nanoTime()}").apply { mkdirs() }
        val isolatedContext = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = this
            override fun getNoBackupFilesDir(): File = isolatedDirectory
        }
        val path = File(isolatedDirectory, "sentryiq-trust-state-v1.bin")
        val trustStore = ProtectedTrustStateStore(
            isolatedContext,
            expectedOwnerId = "lifecycle-test-owner",
            trustedSignerKeys = emptyList()
        )
        val keyStore = AndroidKeystoreMasterKeyStore(
            aliasPrefix = "sentryiq.trust-test.${System.nanoTime()}",
            teeAttestationPolicy = { _, _, _ -> false }
        )
        try {
            path.writeBytes(byteArrayOf(0x53, 0x49, 0x51))
            val coordinator = OwnerMasterIdentitySetupCoordinator(keyStore)
            val token = coordinator.issueConfirmationTokenAfterOwnerAction()
            val failure = assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
                coordinator.createAfterOwnerConfirmation(
                    token,
                    IdentityContinuityStatus.NEVER_INITIALIZED,
                    trustStore,
                    ByteArray(32)
                )
            }
            assertTrue(failure.message.orEmpty().contains("trust material"))
            assertEquals(MasterKeysetStatus.ABSENT, keyStore.lifecycleKeysetStatus())
        } finally {
            path.delete()
            isolatedDirectory.deleteRecursively()
        }
    }

    @Test
    fun absentIdentityRemainsAbsentAfterReadOnlyInspectionAndLoadFailure() {
        val prefix = "sentryiq.absent-test.${System.nanoTime()}"
        val store = AndroidKeystoreMasterKeyStore(
            aliasPrefix = prefix,
            teeAttestationPolicy = { _, _, _ -> false }
        )
        assertEquals(MasterKeysetStatus.ABSENT, store.lifecycleKeysetStatus())
        assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
            store.loadExisting()
        }
        assertEquals(MasterKeysetStatus.ABSENT, store.lifecycleKeysetStatus())
    }

    @Test
    fun onePresentKeyAliasIsIncompleteAndNeverTreatedAsFirstRun() {
        val prefix = "sentryiq.partial-test.${System.nanoTime()}"
        val signingAlias = "$prefix.signing.v1"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
                "AndroidKeyStore"
            )
            generator.init(
                KeyGenParameterSpec.Builder(
                    signingAlias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                ).setKeySize(256).setDigests(KeyProperties.DIGEST_SHA256).build()
            )
            generator.generateKey()

            val store = AndroidKeystoreMasterKeyStore(
                aliasPrefix = prefix,
                teeAttestationPolicy = { _, _, _ -> false }
            )
            assertEquals(MasterKeysetStatus.INCOMPLETE, store.lifecycleKeysetStatus())
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.loadExisting()
            }
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.createInitialMasterKeyset(ByteArray(32))
            }
            assertEquals(MasterKeysetStatus.INCOMPLETE, store.lifecycleKeysetStatus())
        } finally {
            keyStore.deleteEntry(signingAlias)
            keyStore.deleteEntry("$prefix.agreement.v1")
            keyStore.deleteEntry("$prefix.identity-setup-in-progress.v1")
        }
    }


    @Test
    fun completeHardwareKeysetSurvivesStoreReconstructionAndCreationIsIdempotent() {
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        org.junit.Assume.assumeTrue(
            "A secure lock screen is required for authentication-bound Android Keystore keys.",
            keyguard.isDeviceSecure
        )
        val prefix = "sentryiq.restart-test.${System.nanoTime()}"
        val aliases = listOf(
            "$prefix.signing.v1",
            "$prefix.agreement.v1",
            "$prefix.identity-setup-in-progress.v1"
        )
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val firstStore = AndroidKeystoreMasterKeyStore(
                aliasPrefix = prefix,
                // Test policy accepts the emulator/device's TEE attestation path;
                // production policy remains app-supplied and independently validated.
                teeAttestationPolicy = { _, _, _ -> true }
            )
            val created = try {
                firstStore.createInitialMasterKeyset(ByteArray(32))
            } catch (unsupported: AndroidKeystoreMasterKeyStore.StoreException.UnsupportedHardware) {
                org.junit.Assume.assumeNoException(
                    "This device does not expose the required hardware-backed Keystore tier.",
                    unsupported
                )
                return
            }

            assertEquals(MasterKeysetStatus.COMPLETE, firstStore.lifecycleKeysetStatus())
            assertEquals(created, firstStore.loadExisting())

            // An operation prepared before an interrupted-setup marker appears must
            // not cross the final signing boundary after lifecycle state changes.
            val pendingOperation = firstStore.beginSigningOperation(byteArrayOf(7, 8, 9))
            val markerAlias = "$prefix.identity-setup-in-progress.v1"
            val markerGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
                "AndroidKeyStore"
            )
            markerGenerator.init(
                KeyGenParameterSpec.Builder(
                    markerAlias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                ).setKeySize(256).setDigests(KeyProperties.DIGEST_SHA256).build()
            )
            markerGenerator.generateKey()
            try {
                assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                    firstStore.completeSigningOperation(
                        pendingOperation,
                        pendingOperation.cryptoObjectSignature
                    )
                }
            } finally {
                keyStore.deleteEntry(markerAlias)
            }

            // A fresh adapter instance models process/store reconstruction: it must
            // derive the same public descriptor from the surviving Keystore keys.
            val reconstructedStore = AndroidKeystoreMasterKeyStore(
                aliasPrefix = prefix,
                teeAttestationPolicy = { _, _, _ -> true }
            )
            assertEquals(MasterKeysetStatus.COMPLETE, reconstructedStore.lifecycleKeysetStatus())
            val reloaded = reconstructedStore.loadExisting()
            assertEquals(created.signing, reloaded.signing)
            assertEquals(created.keyAgreement, reloaded.keyAgreement)
            assertEquals(created.deviceKeysetDigest, reloaded.deviceKeysetDigest)
            assertEquals(created.hardwareAssurance, reloaded.hardwareAssurance)

            // The owner-facing coordinator must reject a second first-run ceremony
            // when the complete identity already exists, preserving every key.
            val isolatedDirectory = File(context.cacheDir, "identity-recreate-${System.nanoTime()}").apply { mkdirs() }
            val isolatedContext = object : ContextWrapper(context) {
                override fun getApplicationContext(): Context = this
                override fun getNoBackupFilesDir(): File = isolatedDirectory
            }
            val trustStore = ProtectedTrustStateStore(
                isolatedContext,
                expectedOwnerId = "lifecycle-test-owner",
                trustedSignerKeys = emptyList()
            )
            try {
                val coordinator = OwnerMasterIdentitySetupCoordinator(reconstructedStore)
                val token = coordinator.issueConfirmationTokenAfterOwnerAction()
                val failure = assertThrows(OwnerMasterIdentitySetupCoordinator.SetupException::class.java) {
                    coordinator.createAfterOwnerConfirmation(
                        token,
                        IdentityContinuityStatus.NEVER_INITIALIZED,
                        ByteArray(32)
                    ) { trustStore.hasStoredStateMaterial() }
                }
                assertTrue(failure.message.orEmpty().contains("already exists"))
                assertEquals(reloaded, reconstructedStore.loadExisting())
                assertEquals(MasterKeysetStatus.COMPLETE, reconstructedStore.lifecycleKeysetStatus())
            } finally {
                isolatedDirectory.deleteRecursively()
            }

            // The explicit store API itself is also idempotent for a complete keyset.
            assertEquals(reloaded, reconstructedStore.createInitialMasterKeyset(ByteArray(32)))
            assertEquals(reloaded, reconstructedStore.loadExisting())
            assertEquals(MasterKeysetStatus.COMPLETE, reconstructedStore.lifecycleKeysetStatus())
        } finally {
            aliases.forEach { keyStore.deleteEntry(it) }
        }
    }


}
