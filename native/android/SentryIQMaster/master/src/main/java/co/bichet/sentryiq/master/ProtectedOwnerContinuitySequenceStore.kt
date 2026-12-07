package co.bichet.sentryiq.master

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypted, no-backup monotonic response-sequence cache for owner continuity.
 *
 * This is device-local replay protection, not a remote anti-rollback anchor:
 * reinstall/restore or loss of the Android Keystore key must fail closed and
 * require the caller to re-establish trusted continuity state.
 */
class ProtectedOwnerContinuitySequenceStore(context: Context) {
    class SequenceException(message: String, cause: Throwable? = null) : Exception(message, cause)

    private val file = File(context.noBackupFilesDir, "sentryiq-owner-continuity-sequence-v1.bin")
    private val keyAlias = "co.bichet.sentryiq.owner-continuity-sequence-aes-gcm.v1"

    /** Returns zero only when neither encrypted record nor keystore key exists. */
    fun load(): Long = synchronized(lock) {
        if (!file.exists()) {
            if (keyExists()) throw SequenceException("Sequence record is missing while its protection key remains.")
            return@synchronized 0L
        }
        try {
            val encoded = file.readBytes()
            if (encoded.size !in 29..64) throw SequenceException("Sequence record size is invalid.")
            val nonce = encoded.copyOfRange(0, 12)
            val cipherText = encoded.copyOfRange(12, encoded.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, nonce))
            cipher.updateAAD(AAD)
            val plain = cipher.doFinal(cipherText)
            if (plain.size != 8) throw SequenceException("Sequence payload is malformed.")
            val value = ByteBuffer.wrap(plain).long
            if (value < 1) throw SequenceException("Persisted sequence is invalid.")
            value
        } catch (error: SequenceException) {
            throw error
        } catch (error: Exception) {
            throw SequenceException("Continuity sequence is corrupt or its Keystore key is unavailable.", error)
        }
    }

    /** Only strictly increasing sequence values may be committed. */
    fun save(sequence: Long) = synchronized(lock) {
        if (sequence < 1) throw SequenceException("Sequence must be positive.")
        val current = load()
        if (sequence <= current) throw SequenceException("Continuity sequence rollback or replay rejected.")
        try {
            val nonce = ByteArray(12).also(SecureRandom()::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey(), GCMParameterSpec(128, nonce))
            cipher.updateAAD(AAD)
            val encrypted = cipher.doFinal(ByteBuffer.allocate(8).putLong(sequence).array())
            val temporary = File(file.parentFile, file.name + ".tmp")
            FileOutputStream(temporary).use { stream ->
                stream.write(nonce); stream.write(encrypted); stream.fd.sync()
            }
            try {
                Files.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (error: Exception) {
                temporary.delete()
                throw SequenceException("Could not atomically persist continuity sequence.", error)
            }
            if (load() != sequence) throw SequenceException("Persisted continuity sequence failed readback.")
        } catch (error: SequenceException) {
            throw error
        } catch (error: Exception) {
            throw SequenceException("Could not protect continuity sequence.", error)
        }
    }

    private fun keyExists(): Boolean = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(keyAlias)

    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build())
        return generator.generateKey()
    }

    companion object {
        private val lock = Any()
        private val AAD = "SentryIQ.OwnerContinuity.Sequence.v1".toByteArray(Charsets.US_ASCII)
    }
}
