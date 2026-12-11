'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = globalThis.crypto;
if (!crypto || !crypto.subtle) throw new Error('Node.js Web Crypto is required for Gallery tests.');
globalThis.window = globalThis;
globalThis.self = globalThis;

require('../assets/js/gallery_crypto.js');
const gallery = globalThis.SentryIQGalleryCrypto;

function randomCredentialId() {
    return gallery.toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

test('Gallery identity supports passkey unlock, recovery and additional credentials', async () => {
    const accountSalt = gallery.createAccountSalt();
    const prfOne = crypto.getRandomValues(new Uint8Array(32));
    const credentialOne = randomCredentialId();
    const identity = await gallery.createIdentity(prfOne, accountSalt, credentialOne);

    assert.equal(identity.publicKey.kty, 'RSA');
    assert.equal(identity.publicKey.alg, 'RSA-OAEP-256');
    assert.equal(identity.privateKeyEnvelope.version, 1);
    assert.equal(identity.credentialEnvelope.credentialId, credentialOne);

    const unlocked = await gallery.unlockIdentity(
        identity.privateKeyEnvelope,
        identity.credentialEnvelope,
        prfOne,
        credentialOne
    );
    assert.equal(unlocked.privateKey.algorithm.name, 'RSA-OAEP');
    assert.equal(unlocked.rootKey.byteLength, 32);

    const incorrectPrf = crypto.getRandomValues(new Uint8Array(32));
    await assert.rejects(
        gallery.unlockIdentity(identity.privateKeyEnvelope, identity.credentialEnvelope, incorrectPrf, credentialOne),
        /Unable to unlock/
    );
    incorrectPrf.fill(0);

    const wrongCredential = randomCredentialId();
    await assert.rejects(
        gallery.unlockIdentity(identity.privateKeyEnvelope, identity.credentialEnvelope, prfOne, wrongCredential),
        /different passkey/
    );

    const recoveryKey = await gallery.createRecoveryKey();
    const recoverySalt = gallery.createAccountSalt();
    const recoveryEnvelope = await gallery.wrapRootKeyForRecovery(unlocked.rootKey, recoveryKey, recoverySalt);
    const recovered = await gallery.unlockIdentityWithRecovery(
        identity.privateKeyEnvelope,
        recoveryEnvelope,
        recoveryKey
    );

    const incorrectRecoveryKey = await gallery.createRecoveryKey();
    await assert.rejects(
        gallery.unlockIdentityWithRecovery(identity.privateKeyEnvelope, recoveryEnvelope, incorrectRecoveryKey),
        /recovery key is incorrect/
    );
    incorrectRecoveryKey.fill(0);

    const changedRecoveryEnvelope = {
        ...recoveryEnvelope,
        ciphertext: (recoveryEnvelope.ciphertext[0] === 'A' ? 'B' : 'A') + recoveryEnvelope.ciphertext.slice(1)
    };
    await assert.rejects(
        gallery.unlockIdentityWithRecovery(identity.privateKeyEnvelope, changedRecoveryEnvelope, recoveryKey),
        /recovery key is incorrect/
    );
    assert.equal(recovered.privateKey.algorithm.name, 'RSA-OAEP');

    const prfTwo = crypto.getRandomValues(new Uint8Array(32));
    const credentialTwo = randomCredentialId();
    const secondEnvelope = await gallery.wrapRootKeyForPasskey(
        unlocked.rootKey,
        prfTwo,
        accountSalt,
        credentialTwo
    );
    const unlockedOnSecondDevice = await gallery.unlockIdentity(
        identity.privateKeyEnvelope,
        secondEnvelope,
        prfTwo,
        credentialTwo
    );
    assert.equal(unlockedOnSecondDevice.privateKey.algorithm.name, 'RSA-OAEP');

    await assert.rejects(
        gallery.unlockIdentity(identity.privateKeyEnvelope, secondEnvelope, prfOne, credentialTwo),
        /Unable to unlock/
    );

    gallery.clearSecret(identity.rootKey);
    gallery.clearSecret(unlocked.rootKey);
    gallery.clearSecret(recovered.rootKey);
    gallery.clearSecret(unlockedOnSecondDevice.rootKey);
    gallery.clearSecret(recoveryKey);
    gallery.clearSecret(prfOne);
    gallery.clearSecret(prfTwo);
});

test('photo objects decrypt only with the correct key and authenticated context', async () => {
    const accountSalt = gallery.createAccountSalt();
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const credentialId = randomCredentialId();
    const identity = await gallery.createIdentity(prf, accountSalt, credentialId);
    const unlocked = await gallery.unlockIdentity(
        identity.privateKeyEnvelope,
        identity.credentialEnvelope,
        prf,
        credentialId
    );

    const photoId = 'a'.repeat(32);
    const plaintext = new TextEncoder().encode('private photo bytes');
    const encrypted = await gallery.encryptObject(plaintext, identity.publicKey, photoId, 'original');
    const decrypted = await gallery.decryptObject(encrypted.ciphertext, encrypted.envelope, unlocked.privateKey, photoId, 'original');
    assert.deepEqual(new Uint8Array(decrypted), plaintext);

    const keyed = await gallery.encryptObject(plaintext, identity.publicKey, photoId, 'original', 'gk_testkey01');
    assert.equal(keyed.envelope.keyId, 'gk_testkey01');
    const keyedDecrypted = await gallery.decryptObject(keyed.ciphertext, keyed.envelope, unlocked.privateKey, photoId, 'original');
    assert.deepEqual(new Uint8Array(keyedDecrypted), plaintext);

    const secondWrappingKey = await gallery.createAdditionalWrappingKey(unlocked.rootKey);
    const keyring = {
        version: 2,
        active_key_id: 'gk_second02',
        legacy_key_id: 'gk_first01',
        keys: {
            gk_first01: { public_key: identity.publicKey, private_key_envelope: identity.privateKeyEnvelope },
            gk_second02: { public_key: secondWrappingKey.publicKey, private_key_envelope: secondWrappingKey.privateKeyEnvelope }
        }
    };
    const multiKeyUnlock = await gallery.unlockKeyringIdentity(
        keyring, identity.credentialEnvelope, prf, credentialId
    );
    assert.equal(multiKeyUnlock.activeKeyId, 'gk_second02');
    const refreshedKeyring = await gallery.unlockKeyringWithRoot(keyring, unlocked.rootKey);
    assert.equal(refreshedKeyring.activeKeyId, 'gk_second02');
    assert.ok(refreshedKeyring.privateKeys.gk_second02);
    assert.equal(refreshedKeyring.legacyKeyId, 'gk_first01');
    const legacyObjectAfterMigration = await gallery.decryptObject(
        encrypted.ciphertext, encrypted.envelope, multiKeyUnlock.privateKeys,
        photoId, 'original', multiKeyUnlock.legacyKeyId
    );
    assert.deepEqual(new Uint8Array(legacyObjectAfterMigration), plaintext);
    await assert.rejects(
        gallery.decryptObject(encrypted.ciphertext, encrypted.envelope, multiKeyUnlock.privateKeys, photoId, 'original', null),
        /legacy Gallery private key is unavailable/
    );
    const secondKeyObject = await gallery.encryptObject(
        plaintext, multiKeyUnlock.publicKeys.gk_second02, photoId, 'preview', 'gk_second02'
    );
    const secondKeyPlaintext = await gallery.decryptObject(
        secondKeyObject.ciphertext, secondKeyObject.envelope, multiKeyUnlock.privateKeys, photoId, 'preview'
    );
    assert.deepEqual(new Uint8Array(secondKeyPlaintext), plaintext);

    const rewrappedLegacyEnvelope = await gallery.rewrapObjectEnvelope(
        encrypted.envelope, unlocked.privateKey, secondWrappingKey.publicKey, 'gk_second02', photoId, 'original'
    );
    const rewrappedFromKeyring = await gallery.rewrapObjectEnvelope(
        encrypted.envelope, multiKeyUnlock.privateKeys, secondWrappingKey.publicKey,
        'gk_second02', photoId, 'original', multiKeyUnlock.legacyKeyId
    );
    assert.equal(rewrappedFromKeyring.keyId, 'gk_second02');
    assert.equal(rewrappedLegacyEnvelope.keyId, 'gk_second02');
    assert.equal(rewrappedLegacyEnvelope.nonce, encrypted.envelope.nonce, 'Rewrapping must not alter the AES-GCM nonce or ciphertext.');
    const legacyCiphertextStillDecrypts = await gallery.decryptObject(
        encrypted.ciphertext, rewrappedLegacyEnvelope, multiKeyUnlock.privateKeys, photoId, 'original'
    );
    assert.deepEqual(new Uint8Array(legacyCiphertextStillDecrypts), plaintext);

    const recoveryKey = await gallery.createRecoveryKey();
    const recoverySalt = gallery.createAccountSalt();
    const recoveryEnvelope = await gallery.wrapRootKeyForRecovery(unlocked.rootKey, recoveryKey, recoverySalt);
    const recoveredKeyring = await gallery.unlockKeyringIdentityWithRecovery(keyring, recoveryEnvelope, recoveryKey);
    const recoveredPlaintext = await gallery.decryptObject(
        secondKeyObject.ciphertext, secondKeyObject.envelope, recoveredKeyring.privateKeys, photoId, 'preview'
    );
    assert.deepEqual(new Uint8Array(recoveredPlaintext), plaintext);
    gallery.clearSecret(multiKeyUnlock.rootKey);
    gallery.clearSecret(recoveredKeyring.rootKey);
    gallery.clearSecret(recoveryKey);
    await assert.rejects(
        gallery.encryptObject(plaintext, identity.publicKey, photoId, 'original', 'bad'),
        /Invalid Gallery encryption key identifier/
    );
    await assert.rejects(
        gallery.decryptObject(keyed.ciphertext, { ...keyed.envelope, keyId: 'bad' }, unlocked.privateKey, photoId, 'original'),
        /Invalid Gallery encryption key identifier/
    );

    const tampered = encrypted.ciphertext.slice();
    tampered[0] ^= 1;
    await assert.rejects(
        gallery.decryptObject(tampered, encrypted.envelope, unlocked.privateKey, photoId, 'original'),
        /authentication failed/
    );
    await assert.rejects(
        gallery.decryptObject(encrypted.ciphertext, encrypted.envelope, unlocked.privateKey, photoId, 'thumbnail'),
        /metadata does not match/
    );

    await assert.rejects(
        gallery.decryptObject(encrypted.ciphertext, encrypted.envelope, unlocked.privateKey, 'b'.repeat(32), 'original'),
        /metadata does not match/
    );
    await assert.rejects(
        gallery.decryptObject(encrypted.ciphertext, { ...encrypted.envelope, nonce: 'AA' }, unlocked.privateKey, photoId, 'original'),
        /Invalid Gallery object envelope/
    );
    const changedWrappedKey = {
        ...encrypted.envelope,
        wrappedDek: (encrypted.envelope.wrappedDek[0] === 'A' ? 'B' : 'A') + encrypted.envelope.wrappedDek.slice(1)
    };
    await assert.rejects(
        gallery.decryptObject(encrypted.ciphertext, changedWrappedKey, unlocked.privateKey, photoId, 'original'),
        /Unable to unlock this Gallery object/
    );
    await assert.rejects(
        gallery.encryptObject(plaintext, identity.publicKey, 'not-an-opaque-id', 'original'),
        /Invalid Gallery object identifier/
    );
    await assert.rejects(
        gallery.encryptObject(plaintext, identity.publicKey, photoId, 'unknown-role'),
        /Invalid Gallery object role/
    );

    gallery.clearSecret(identity.rootKey);
    gallery.clearSecret(unlocked.rootKey);
    gallery.clearSecret(prf);
});

test('Gallery root key can be wrapped by the Sentry Vault VMK and unlocked only with that VMK', async () => {
    const galleryRootKey = crypto.getRandomValues(new Uint8Array(32));
    const vaultMasterKey = crypto.getRandomValues(new Uint8Array(32));
    const wrapper = await gallery.wrapRootKeyForVault(galleryRootKey, vaultMasterKey);
    assert.equal(wrapper.version, 1);
    assert.equal(wrapper.algorithm, 'A256GCM');
    assert.equal(wrapper.ciphertext.length, 64);
    const recovered = await gallery.unwrapRootKeyFromVault(wrapper, vaultMasterKey);
    assert.deepEqual(Buffer.from(recovered), Buffer.from(galleryRootKey));
    const wrongVmk = crypto.getRandomValues(new Uint8Array(32));
    await assert.rejects(gallery.unwrapRootKeyFromVault(wrapper, wrongVmk), /Unable to unlock/);
    wrongVmk.fill(0);
    recovered.fill(0);
    vaultMasterKey.fill(0);
    galleryRootKey.fill(0);
});

test('Gallery Vault-key wrapper rejects unknown fields and malformed ciphertext encoding', async () => {
    const galleryRootKey = crypto.getRandomValues(new Uint8Array(32));
    const vaultMasterKey = crypto.getRandomValues(new Uint8Array(32));
    const wrapper = await gallery.wrapRootKeyForVault(galleryRootKey, vaultMasterKey);
    await assert.rejects(gallery.unwrapRootKeyFromVault({ ...wrapper, extra: true }, vaultMasterKey), /fields are invalid/);
    await assert.rejects(gallery.unwrapRootKeyFromVault({ ...wrapper, ciphertext: 'bad' }, vaultMasterKey), /encoding or length/);
    galleryRootKey.fill(0);
    vaultMasterKey.fill(0);
});
