package co.bichet.sentryiq.master

import android.content.Context
import android.content.ContextWrapper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyStore
import javax.crypto.KeyGenerator

class OwnerMasterIdentityLifecycleInstrumentationTest {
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
                store.beginSigningOperation(byteArrayOf(1))
            }
            assertThrows(AndroidKeystoreMasterKeyStore.StoreException.IncompleteKeyset::class.java) {
                store.deriveKey(byteArrayOf(1), byteArrayOf(), byteArrayOf())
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
        val original = path.takeIf { it.exists() }?.readBytes()
        val originalWasFile = path.isFile
        try {
            path.delete()
            assertFalse(store.hasStoredStateMaterial())

            path.writeBytes(byteArrayOf(0x53, 0x49, 0x51))
            assertTrue(store.hasStoredStateMaterial())
            assertThrows(ProtectedTrustStateStore.StateException::class.java) {
                // A malformed existing record is not equivalent to an empty first-run store.
                store.loadPreviousState(
                    ProtectedTrustStateStore.RegistryAnchor(
                        sequence = 1u,
                        bundleSha256 = ByteArray(32),
                        signedPayload = byteArrayOf(1),
                        signature = ByteArray(64),
                        issuedAt = 1_700_000_000,
                        expiresAt = 1_700_086_400,
                        previousBundleSha256 = null,
                        ownerId = "lifecycle-test-owner",
                        signerKeyId = "test"
                    ),
                    nowEpochSeconds = 1_700_000_100
                )
            }
        } finally {
            path.delete()
            if (original != null && originalWasFile) path.writeBytes(original)
            isolatedDirectory.deleteRecursively()
        }
    }
}
