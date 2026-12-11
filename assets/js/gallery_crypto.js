(function (root) {
    'use strict';

    const VERSION = 1;
    const RSA_ALGORITHM = { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
    const PRIVATE_KEY_INFO = 'SentryIQ Gallery private-key envelope v1';
    const CREDENTIAL_KEY_INFO = 'SentryIQ Gallery credential wrapper v1';
    const RECOVERY_KEY_INFO = 'SentryIQ Gallery recovery wrapper v1';
    const OBJECT_INFO = 'SentryIQ Gallery object v1';
    const encoder = new TextEncoder();

    function requireCrypto() {
        if (!root.crypto || !root.crypto.subtle || !root.crypto.getRandomValues) {
            throw new Error('This browser does not provide the cryptography required by SentryIQ Gallery.');
        }
        return root.crypto;
    }

    function bytes(value) {
        if (value instanceof Uint8Array) return value;
        if (value instanceof ArrayBuffer) return new Uint8Array(value);
        if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        throw new TypeError('Expected binary data.');
    }

    function toBase64Url(value) {
        const input = bytes(value);
        let binary = '';
        for (let offset = 0; offset < input.length; offset += 0x8000) {
            binary += String.fromCharCode.apply(null, input.subarray(offset, offset + 0x8000));
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    function fromBase64Url(value) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid encoded cryptographic data.');
        const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
        const binary = atob(base64);
        const output = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) output[i] = binary.charCodeAt(i);
        return output;
    }

    function randomBytes(length) {
        return requireCrypto().getRandomValues(new Uint8Array(length));
    }

    function validateCredentialId(credentialId) {
        if (typeof credentialId !== 'string' || credentialId.length < 16 || credentialId.length > 2048 || !/^[A-Za-z0-9_-]+$/.test(credentialId)) {
            throw new Error('Invalid passkey credential identifier.');
        }
    }

    function validatePhotoId(photoId) {
        if (typeof photoId !== 'string' || !/^[a-f0-9]{32}$/.test(photoId)) throw new Error('Invalid Gallery object identifier.');
    }

    function validateRole(role) {
        if (!['original', 'thumbnail', 'preview', 'metadata'].includes(role)) throw new Error('Invalid Gallery object role.');
    }

    function validateKeyId(keyId) {
        if (typeof keyId !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(keyId)) {
            throw new Error('Invalid Gallery encryption key identifier.');
        }
        return keyId;
    }

    async function derivePrfWrappingKey(prfOutput, salt, credentialId) {
        const subtle = requireCrypto().subtle;
        const prf = bytes(prfOutput);
        const saltBytes = bytes(salt);
        validateCredentialId(credentialId);
        if (prf.byteLength !== 32 || saltBytes.byteLength !== 32) throw new Error('Invalid passkey key material.');
        const material = await subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
        return subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: encoder.encode(CREDENTIAL_KEY_INFO + '|' + credentialId) },
            material,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    async function wrapRootKeyForPasskey(rootKey, prfOutput, accountSalt, credentialId) {
        const subtle = requireCrypto().subtle;
        const root = bytes(rootKey);
        const salt = bytes(accountSalt);
        validateCredentialId(credentialId);
        if (root.byteLength !== 32 || salt.byteLength !== 32) throw new Error('Invalid Gallery key material.');
        const wrappingKey = await derivePrfWrappingKey(prfOutput, salt, credentialId);
        const iv = randomBytes(12);
        const aad = encoder.encode(CREDENTIAL_KEY_INFO + '|' + credentialId);
        const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, wrappingKey, root);
        return {
            version: VERSION,
            algorithm: 'A256GCM',
            kdf: 'HKDF-SHA-256',
            salt: toBase64Url(salt),
            iv: toBase64Url(iv),
            ciphertext: toBase64Url(ciphertext),
            credentialId: credentialId
        };
    }

    async function unwrapRootKeyFromPasskey(envelope, prfOutput, credentialId) {
        const subtle = requireCrypto().subtle;
        if (!envelope || envelope.version !== VERSION || envelope.algorithm !== 'A256GCM' || envelope.kdf !== 'HKDF-SHA-256') {
            throw new Error('Unsupported Gallery passkey envelope.');
        }
        validateCredentialId(credentialId);
        if (envelope.credentialId !== credentialId) throw new Error('This Gallery key envelope belongs to a different passkey.');
        const salt = fromBase64Url(envelope.salt);
        const iv = fromBase64Url(envelope.iv);
        const ciphertext = fromBase64Url(envelope.ciphertext);
        if (salt.byteLength !== 32 || iv.byteLength !== 12 || ciphertext.byteLength !== 48) throw new Error('Invalid Gallery passkey envelope.');
        const wrappingKey = await derivePrfWrappingKey(prfOutput, salt, credentialId);
        const aad = encoder.encode(CREDENTIAL_KEY_INFO + '|' + credentialId);
        try {
            const rootKey = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, wrappingKey, ciphertext);
            if (rootKey.byteLength !== 32) throw new Error('Invalid Gallery root key.');
            return new Uint8Array(rootKey);
        } catch (_) {
            throw new Error('Unable to unlock the Gallery with this passkey.');
        }
    }

    async function encryptPrivateKey(privateKeyJwk, rootKey) {
        const subtle = requireCrypto().subtle;
        const key = await subtle.importKey('raw', bytes(rootKey), { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = randomBytes(12);
        const aad = encoder.encode(PRIVATE_KEY_INFO);
        const plaintext = encoder.encode(JSON.stringify(privateKeyJwk));
        const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, plaintext);
        return { version: VERSION, algorithm: 'A256GCM', iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) };
    }

    async function decryptPrivateKey(envelope, rootKey) {
        const subtle = requireCrypto().subtle;
        if (!envelope || envelope.version !== VERSION || envelope.algorithm !== 'A256GCM') throw new Error('Unsupported Gallery private-key envelope.');
        const iv = fromBase64Url(envelope.iv);
        const ciphertext = fromBase64Url(envelope.ciphertext);
        if (iv.byteLength !== 12 || ciphertext.byteLength < 17) throw new Error('Invalid Gallery private-key envelope.');
        const key = await subtle.importKey('raw', bytes(rootKey), { name: 'AES-GCM' }, false, ['decrypt']);
        let plaintext = null;
        let serializedJwk = '';
        let jwk = null;
        try {
            try {
                plaintext = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(PRIVATE_KEY_INFO), tagLength: 128 }, key, ciphertext);
            } catch (_) {
                throw new Error('Unable to unlock the Gallery private key.');
            }
            try {
                serializedJwk = new TextDecoder().decode(plaintext);
                jwk = JSON.parse(serializedJwk);
            } catch (_) {
                throw new Error('The Gallery private-key envelope is invalid.');
            }
            return await subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
        } finally {
            if (plaintext) new Uint8Array(plaintext).fill(0);
            serializedJwk = '';
            if (jwk && typeof jwk === 'object') {
                for (const field of Object.keys(jwk)) {
                    if (Array.isArray(jwk[field])) jwk[field].fill('');
                    delete jwk[field];
                }
            }
        }
    }

    async function createIdentity(prfOutput, accountSalt, credentialId) {
        const subtle = requireCrypto().subtle;
        validateCredentialId(credentialId);
        if (bytes(accountSalt).byteLength !== 32) throw new Error('Gallery account salt must be 32 bytes.');

        const pair = await subtle.generateKey(RSA_ALGORITHM, true, ['encrypt', 'decrypt']);
        const publicKey = await subtle.exportKey('jwk', pair.publicKey);
        const privateKeyJwk = await subtle.exportKey('jwk', pair.privateKey);
        const rootKey = randomBytes(32);
        const privateKeyEnvelope = await encryptPrivateKey(privateKeyJwk, rootKey);
        const credentialEnvelope = await wrapRootKeyForPasskey(rootKey, prfOutput, accountSalt, credentialId);
        return { publicKey, privateKeyEnvelope, credentialEnvelope, rootKey };
    }

    async function unlockIdentity(privateKeyEnvelope, credentialEnvelope, prfOutput, credentialId) {
        const rootKey = await unwrapRootKeyFromPasskey(credentialEnvelope, prfOutput, credentialId);
        try {
            const privateKey = await decryptPrivateKey(privateKeyEnvelope, rootKey);
            return { privateKey, rootKey };
        } catch (error) {
            rootKey.fill(0);
            throw error;
        }
    }

    async function createAdditionalWrappingKey(rootKey) {
        const subtle = requireCrypto().subtle;
        const pair = await subtle.generateKey(RSA_ALGORITHM, true, ['encrypt', 'decrypt']);
        const publicKey = await subtle.exportKey('jwk', pair.publicKey);
        const privateKeyJwk = await subtle.exportKey('jwk', pair.privateKey);
        const privateKeyEnvelope = await encryptPrivateKey(privateKeyJwk, rootKey);
        return { publicKey, privateKeyEnvelope };
    }

    async function unlockKeyringWithRoot(keyring, rootKey) {
        if (!keyring || keyring.version !== 2 || !keyring.keys || typeof keyring.keys !== 'object'
            || !keyring.active_key_id || !Object.prototype.hasOwnProperty.call(keyring.keys, keyring.active_key_id)) {
            throw new Error('The Gallery encryption keyring is invalid.');
        }
        if (bytes(rootKey).byteLength !== 32) throw new Error('The unlocked Gallery root key is invalid.');
        if (keyring.legacy_key_id !== undefined && keyring.legacy_key_id !== null) validateKeyId(keyring.legacy_key_id);
        const privateKeys = Object.create(null);
        const publicKeys = Object.create(null);
        for (const keyId of Object.keys(keyring.keys)) {
            validateKeyId(keyId);
            const entry = keyring.keys[keyId];
            if (!entry || !entry.public_key || !entry.private_key_envelope) {
                throw new Error('The Gallery encryption keyring entry is invalid.');
            }
            publicKeys[keyId] = entry.public_key;
            privateKeys[keyId] = await decryptPrivateKey(entry.private_key_envelope, rootKey);
        }
        return {
            privateKeys,
            publicKeys,
            activeKeyId: keyring.active_key_id,
            legacyKeyId: keyring.legacy_key_id || null
        };
    }

    async function unlockKeyringIdentity(keyring, credentialEnvelope, prfOutput, credentialId) {
        if (!keyring || keyring.version !== 2 || !keyring.keys || typeof keyring.keys !== 'object'
            || !keyring.active_key_id || !Object.prototype.hasOwnProperty.call(keyring.keys, keyring.active_key_id)) {
            throw new Error('The Gallery encryption keyring is invalid.');
        }
        if (keyring.legacy_key_id !== undefined && keyring.legacy_key_id !== null) validateKeyId(keyring.legacy_key_id);
        const rootKey = await unwrapRootKeyFromPasskey(credentialEnvelope, prfOutput, credentialId);
        const privateKeys = Object.create(null);
        const publicKeys = Object.create(null);
        try {
            for (const keyId of Object.keys(keyring.keys)) {
                validateKeyId(keyId);
                const entry = keyring.keys[keyId];
                if (!entry || !entry.public_key || !entry.private_key_envelope) throw new Error('The Gallery encryption keyring entry is invalid.');
                privateKeys[keyId] = await decryptPrivateKey(entry.private_key_envelope, rootKey);
                publicKeys[keyId] = entry.public_key;
            }
            return { privateKeys, publicKeys, activeKeyId: keyring.active_key_id, legacyKeyId: keyring.legacy_key_id || null, rootKey };
        } catch (error) {
            rootKey.fill(0);
            throw error;
        }
    }

    async function unlockKeyringIdentityWithRecovery(keyring, recoveryEnvelope, recoveryKey) {
        if (!keyring || keyring.version !== 2 || !keyring.keys || typeof keyring.keys !== 'object'
            || !keyring.active_key_id || !Object.prototype.hasOwnProperty.call(keyring.keys, keyring.active_key_id)) {
            throw new Error('The Gallery encryption keyring is invalid.');
        }
        if (keyring.legacy_key_id !== undefined && keyring.legacy_key_id !== null) validateKeyId(keyring.legacy_key_id);
        const rootKey = await unwrapRootKeyFromRecovery(recoveryEnvelope, recoveryKey);
        const privateKeys = Object.create(null);
        const publicKeys = Object.create(null);
        try {
            for (const keyId of Object.keys(keyring.keys)) {
                validateKeyId(keyId);
                const entry = keyring.keys[keyId];
                if (!entry || !entry.public_key || !entry.private_key_envelope) throw new Error('The Gallery encryption keyring entry is invalid.');
                privateKeys[keyId] = await decryptPrivateKey(entry.private_key_envelope, rootKey);
                publicKeys[keyId] = entry.public_key;
            }
            return { privateKeys, publicKeys, activeKeyId: keyring.active_key_id, legacyKeyId: keyring.legacy_key_id || null, rootKey };
        } catch (error) {
            rootKey.fill(0);
            throw error;
        }
    }

    async function createRecoveryKey() {
        return randomBytes(32);
    }

    async function wrapRootKeyForRecovery(rootKey, recoveryKey, recoverySalt) {
        const subtle = requireCrypto().subtle;
        const root = bytes(rootKey);
        const recovery = bytes(recoveryKey);
        const salt = bytes(recoverySalt);
        if (root.byteLength !== 32 || recovery.byteLength !== 32 || salt.byteLength !== 32) throw new Error('Invalid Gallery recovery material.');
        const material = await subtle.importKey('raw', recovery, 'HKDF', false, ['deriveKey']);
        const wrappingKey = await subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode(RECOVERY_KEY_INFO) },
            material,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt']
        );
        const iv = randomBytes(12);
        const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(RECOVERY_KEY_INFO), tagLength: 128 }, wrappingKey, root);
        return { version: VERSION, algorithm: 'A256GCM', kdf: 'HKDF-SHA-256', salt: toBase64Url(salt), iv: toBase64Url(iv), ciphertext: toBase64Url(ciphertext) };
    }

    async function unwrapRootKeyFromRecovery(envelope, recoveryKey) {
        const subtle = requireCrypto().subtle;
        if (!envelope || envelope.version !== VERSION || envelope.algorithm !== 'A256GCM' || envelope.kdf !== 'HKDF-SHA-256') throw new Error('Unsupported Gallery recovery envelope.');
        const salt = fromBase64Url(envelope.salt);
        const iv = fromBase64Url(envelope.iv);
        const ciphertext = fromBase64Url(envelope.ciphertext);
        const recovery = bytes(recoveryKey);
        if (salt.byteLength !== 32 || iv.byteLength !== 12 || ciphertext.byteLength !== 48 || recovery.byteLength !== 32) throw new Error('Invalid Gallery recovery material.');
        const material = await subtle.importKey('raw', recovery, 'HKDF', false, ['deriveKey']);
        const wrappingKey = await subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode(RECOVERY_KEY_INFO) },
            material,
            { name: 'AES-GCM', length: 256 },
            false,
            ['decrypt']
        );
        try {
            return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(RECOVERY_KEY_INFO), tagLength: 128 }, wrappingKey, ciphertext));
        } catch (_) {
            throw new Error('The Gallery recovery key is incorrect.');
        }
    }

    async function unlockIdentityWithRecovery(privateKeyEnvelope, recoveryEnvelope, recoveryKey) {
        const rootKey = await unwrapRootKeyFromRecovery(recoveryEnvelope, recoveryKey);
        try {
            const privateKey = await decryptPrivateKey(privateKeyEnvelope, rootKey);
            return { privateKey, rootKey };
        } catch (error) {
            rootKey.fill(0);
            throw error;
        }
    }

    async function importGalleryPublicKey(jwk) {
        if (!jwk || jwk.kty !== 'RSA' || (jwk.alg && jwk.alg !== 'RSA-OAEP-256')) throw new Error('Invalid Gallery public key.');
        return requireCrypto().subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    }

    function objectAad(photoId, role) {
        validatePhotoId(photoId);
        validateRole(role);
        return encoder.encode(OBJECT_INFO + '|' + photoId + '|' + role);
    }

    async function encryptObject(plaintext, publicKeyJwk, photoId, role, keyId) {
        const subtle = requireCrypto().subtle;
        const publicKey = await importGalleryPublicKey(publicKeyJwk);
        const aad = objectAad(photoId, role);
        const dekRaw = randomBytes(32);
        const nonce = randomBytes(12);
        try {
            const dek = await subtle.importKey('raw', dekRaw, { name: 'AES-GCM' }, false, ['encrypt']);
            const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, dek, bytes(plaintext));
            const wrappedDek = await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, dekRaw);
            return {
                ciphertext: new Uint8Array(ciphertext),
                envelope: {
                    version: VERSION,
                    algorithm: 'A256GCM',
                    keyWrap: 'RSA-OAEP-256',
                    nonce: toBase64Url(nonce),
                    wrappedDek: toBase64Url(wrappedDek),
                    photoId: photoId,
                    role: role,
                    ...(keyId === undefined || keyId === null ? {} : { keyId: validateKeyId(keyId) })
                }
            };
        } finally {
            dekRaw.fill(0);
        }
    }

    async function rewrapObjectEnvelope(envelope, privateKeyOrMap, newPublicKeyJwk, newKeyId, expectedPhotoId, expectedRole, legacyKeyId) {
        const subtle = requireCrypto().subtle;
        if (!envelope || envelope.version !== VERSION || envelope.algorithm !== 'A256GCM' || envelope.keyWrap !== 'RSA-OAEP-256') {
            throw new Error('Unsupported Gallery object envelope.');
        }
        if (envelope.photoId !== expectedPhotoId || envelope.role !== expectedRole) {
            throw new Error('Gallery object metadata does not match the requested object.');
        }
        if (envelope.keyId !== undefined) validateKeyId(envelope.keyId);
        validateKeyId(newKeyId);
        const oldKeyId = envelope.keyId || legacyKeyId;
        const oldPrivateKey = oldKeyId && privateKeyOrMap && Object.prototype.hasOwnProperty.call(privateKeyOrMap, oldKeyId)
            ? privateKeyOrMap[oldKeyId]
            : (privateKeyOrMap && privateKeyOrMap.type === 'private' ? privateKeyOrMap : null);
        if (!oldPrivateKey) throw new Error('No Gallery private key is available to rewrap this object.');
        const nonce = fromBase64Url(envelope.nonce);
        const wrappedDek = fromBase64Url(envelope.wrappedDek);
        if (nonce.byteLength !== 12 || wrappedDek.byteLength !== 384) throw new Error('Invalid Gallery object envelope.');
        const newPublicKey = await importGalleryPublicKey(newPublicKeyJwk);
        let dekRaw;
        try {
            dekRaw = await subtle.decrypt({ name: 'RSA-OAEP' }, oldPrivateKey, wrappedDek);
        } catch (_) {
            throw new Error('Unable to unlock this Gallery object for key migration.');
        }
        if (dekRaw.byteLength !== 32) {
            new Uint8Array(dekRaw).fill(0);
            throw new Error('Invalid Gallery object key.');
        }
        try {
            const newWrappedDek = await subtle.encrypt({ name: 'RSA-OAEP' }, newPublicKey, dekRaw);
            return {
                ...envelope,
                keyId: newKeyId,
                wrappedDek: toBase64Url(newWrappedDek)
            };
        } finally {
            new Uint8Array(dekRaw).fill(0);
        }
    }

    async function decryptObject(ciphertext, envelope, privateKeyOrMap, expectedPhotoId, expectedRole, legacyKeyId) {
        const subtle = requireCrypto().subtle;
        if (!envelope || envelope.version !== VERSION || envelope.algorithm !== 'A256GCM' || envelope.keyWrap !== 'RSA-OAEP-256') {
            throw new Error('Unsupported Gallery object envelope.');
        }
        if (envelope.photoId !== expectedPhotoId || envelope.role !== expectedRole) throw new Error('Gallery object metadata does not match the requested object.');
        if (envelope.keyId !== undefined) validateKeyId(envelope.keyId);
        const aad = objectAad(expectedPhotoId, expectedRole);
        const nonce = fromBase64Url(envelope.nonce);
        const wrappedDek = fromBase64Url(envelope.wrappedDek);
        if (nonce.byteLength !== 12 || wrappedDek.byteLength !== 384) throw new Error('Invalid Gallery object envelope.');
        const objectKeyId = envelope.keyId || legacyKeyId;
        let privateKey;
        if (objectKeyId && privateKeyOrMap && Object.prototype.hasOwnProperty.call(privateKeyOrMap, objectKeyId)) {
            privateKey = privateKeyOrMap[objectKeyId];
        } else if (privateKeyOrMap && privateKeyOrMap.type === 'private') {
            privateKey = privateKeyOrMap;
        } else if (objectKeyId) {
            throw new Error('No Gallery private key is available for this encrypted object.');
        } else if (privateKeyOrMap && typeof privateKeyOrMap.type === 'undefined') {
            throw new Error('The legacy Gallery private key is unavailable for this object.');
        } else {
            privateKey = privateKeyOrMap;
        }
        let dekRaw;
        try {
            dekRaw = await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, wrappedDek);
        } catch (_) {
            throw new Error('Unable to unlock this Gallery object.');
        }
        if (dekRaw.byteLength !== 32) throw new Error('Invalid Gallery object key.');
        try {
            const dek = await subtle.importKey('raw', dekRaw, { name: 'AES-GCM' }, false, ['decrypt']);
            try {
                return await subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, dek, bytes(ciphertext));
            } catch (_) {
                throw new Error('Gallery object authentication failed. The data may have been changed.');
            }
        } finally {
            new Uint8Array(dekRaw).fill(0);
        }
    }

    const VAULT_ROOT_KEY_INFO = 'SentryIQ Gallery root key VMK wrapper v1';

    async function wrapRootKeyForVault(rootKey, vaultMasterKey) {
        const subtle = requireCrypto().subtle;
        const rootKeyBytes = bytes(rootKey);
        const vmkBytes = bytes(vaultMasterKey);
        if (rootKeyBytes.byteLength !== 32 || vmkBytes.byteLength !== 32) {
            throw new Error('Gallery root key and Vault Master Key must each be 32 bytes.');
        }
        const key = await subtle.importKey('raw', vmkBytes, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = randomBytes(12);
        const aad = encoder.encode(VAULT_ROOT_KEY_INFO);
        const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, rootKeyBytes);
        return {
            version: 1,
            algorithm: 'A256GCM',
            aad: VAULT_ROOT_KEY_INFO,
            iv: toBase64Url(iv),
            ciphertext: toBase64Url(ciphertext)
        };
    }

    async function unwrapRootKeyFromVault(envelope, vaultMasterKey) {
        const subtle = requireCrypto().subtle;
        const vmkBytes = bytes(vaultMasterKey);
        if (vmkBytes.byteLength !== 32 || !envelope || typeof envelope !== 'object' ||
            Array.isArray(envelope) || envelope.version !== 1 || envelope.algorithm !== 'A256GCM' ||
            envelope.aad !== VAULT_ROOT_KEY_INFO) {
            throw new Error('Unsupported Gallery Vault-key wrapper.');
        }
        const fields = Object.keys(envelope).sort();
        if (fields.join(',') !== ['aad', 'algorithm', 'ciphertext', 'iv', 'version'].sort().join(',')) {
            throw new Error('Gallery Vault-key wrapper fields are invalid.');
        }
        const iv = fromBase64Url(envelope.iv);
        const ciphertext = fromBase64Url(envelope.ciphertext);
        if (iv.byteLength !== 12 || ciphertext.byteLength !== 48 ||
            toBase64Url(iv) !== envelope.iv || toBase64Url(ciphertext) !== envelope.ciphertext) {
            throw new Error('Gallery Vault-key wrapper encoding or length is invalid.');
        }
        const key = await subtle.importKey('raw', vmkBytes, { name: 'AES-GCM' }, false, ['decrypt']);
        try {
            const rootKey = await subtle.decrypt({
                name: 'AES-GCM', iv, additionalData: encoder.encode(VAULT_ROOT_KEY_INFO), tagLength: 128
            }, key, ciphertext);
            if (rootKey.byteLength !== 32) throw new Error('Gallery root key length is invalid.');
            return new Uint8Array(rootKey);
        } catch (_) {
            throw new Error('Unable to unlock the Gallery using the SentryIQ Vault key.');
        }
    }

    root.SentryIQGalleryCrypto = Object.freeze({
        createAccountSalt: function () { return randomBytes(32); },
        createRecoveryKey: createRecoveryKey,
        createIdentity: createIdentity,
        unlockIdentity: unlockIdentity,
        decryptPrivateKey: decryptPrivateKey,
        createAdditionalWrappingKey: createAdditionalWrappingKey,
        unlockKeyringIdentity: unlockKeyringIdentity,
        unlockKeyringWithRoot: unlockKeyringWithRoot,
        unlockKeyringIdentityWithRecovery: unlockKeyringIdentityWithRecovery,
        wrapRootKeyForPasskey: wrapRootKeyForPasskey,
        wrapRootKeyForVault: wrapRootKeyForVault,
        unwrapRootKeyFromVault: unwrapRootKeyFromVault,
        wrapRootKeyForRecovery: wrapRootKeyForRecovery,
        unlockIdentityWithRecovery: unlockIdentityWithRecovery,
        clearSecret: function (secret) { if (secret instanceof Uint8Array) secret.fill(0); },
        encryptObject: encryptObject,
        decryptObject: decryptObject,
        rewrapObjectEnvelope: rewrapObjectEnvelope,
        toBase64Url: toBase64Url,
        fromBase64Url: fromBase64Url
    });
}(typeof window !== 'undefined' ? window : self));
