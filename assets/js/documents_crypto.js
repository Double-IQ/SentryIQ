(function (root) {
    'use strict';

    const VERSION = 1;
    const SUITE = 'HKDF-SHA-256+A256GCM';
    const DOMAIN = 'documents';
    const encoder = new TextEncoder();

    function subtle() {
        if (!root.crypto || !root.crypto.subtle || !root.crypto.getRandomValues) {
            throw new Error('Web Crypto is required for encrypted Documents.');
        }
        return root.crypto.subtle;
    }

    function asBytes(value, name) {
        if (value instanceof Uint8Array) return value;
        if (value instanceof ArrayBuffer) return new Uint8Array(value);
        if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        throw new TypeError(name + ' must be binary data.');
    }

    function validateContext(context) {
        if (!context || typeof context !== 'object') throw new TypeError('Document encryption context is required.');
        if (typeof context.objectId !== 'string' || !/^[a-f0-9]{32}$/.test(context.objectId)) {
            throw new Error('Invalid opaque document identifier.');
        }
        if (!['content', 'metadata'].includes(context.role)) throw new Error('Invalid document object role.');
        if (!Number.isSafeInteger(context.domainEpoch) || context.domainEpoch < 1) throw new Error('Invalid Documents domain epoch.');
        if (typeof context.rootKeyId !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(context.rootKeyId)) {
            throw new Error('Invalid Documents root-key identifier.');
        }
        if (typeof context.dekId !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(context.dekId)) {
            throw new Error('Invalid document data-key identifier.');
        }
    }

    function base64url(value) {
        const input = asBytes(value, 'Encoded value');
        let binary = '';
        for (let offset = 0; offset < input.length; offset += 0x8000) {
            binary += String.fromCharCode.apply(null, input.subarray(offset, offset + 0x8000));
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    function unbase64url(value, expectedLength, label) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid ' + label + ' encoding.');
        const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
        const output = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) output[i] = binary.charCodeAt(i);
        if (expectedLength !== null && output.byteLength !== expectedLength) throw new Error('Invalid ' + label + ' length.');
        return output;
    }

    function objectAad(context) {
        return encoder.encode([
            'SentryIQ', 'Documents', 'object', 'v' + VERSION,
            context.objectId, context.role, String(context.domainEpoch),
            context.rootKeyId, context.dekId
        ].join('|'));
    }

    function wrapAad(context) {
        return encoder.encode([
            'SentryIQ', 'Documents', 'DEK-wrapper', 'v' + VERSION,
            context.objectId, context.role, String(context.domainEpoch),
            context.rootKeyId, context.dekId, SUITE
        ].join('|'));
    }

    async function deriveWrappingKey(domainRoot, salt, context) {
        const rootKey = asBytes(domainRoot, 'Documents root key');
        if (rootKey.byteLength !== 32) throw new Error('Documents root key must be 32 bytes.');
        const material = await subtle().importKey('raw', rootKey, 'HKDF', false, ['deriveKey']);
        return subtle().deriveKey({
            name: 'HKDF',
            hash: 'SHA-256',
            salt: salt,
            info: encoder.encode('SentryIQ Documents DEK wrapping key v1|' + context.rootKeyId + '|' + context.domainEpoch)
        }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    }

    function randomBytes(length) {
        return root.crypto.getRandomValues(new Uint8Array(length));
    }

    async function encrypt(plaintext, domainRootKey, context) {
        validateContext(context);
        const input = asBytes(plaintext, 'Document plaintext');
        const dekRaw = randomBytes(32);
        const objectNonce = randomBytes(12);
        const wrapSalt = randomBytes(32);
        const wrapNonce = randomBytes(12);
        try {
            const dek = await subtle().importKey('raw', dekRaw, { name: 'AES-GCM' }, false, ['encrypt']);
            const ciphertext = await subtle().encrypt({
                name: 'AES-GCM', iv: objectNonce, additionalData: objectAad(context), tagLength: 128
            }, dek, input);
            const wrappingKey = await deriveWrappingKey(domainRootKey, wrapSalt, context);
            const wrappedDek = await subtle().encrypt({
                name: 'AES-GCM', iv: wrapNonce, additionalData: wrapAad(context), tagLength: 128
            }, wrappingKey, dekRaw);
            return {
                ciphertext: new Uint8Array(ciphertext),
                envelope: {
                    version: VERSION,
                    domain: DOMAIN,
                    suite: SUITE,
                    object_id: context.objectId,
                    role: context.role,
                    domain_epoch: context.domainEpoch,
                    root_key_id: context.rootKeyId,
                    dek_id: context.dekId,
                    nonce: base64url(objectNonce),
                    wrap_salt: base64url(wrapSalt),
                    wrap_nonce: base64url(wrapNonce),
                    wrapped_dek: base64url(wrappedDek)
                }
            };
        } finally {
            dekRaw.fill(0);
        }
    }

    async function decrypt(ciphertext, envelope, domainRootKey, expectedContext) {
        validateContext(expectedContext);
        if (!envelope || envelope.version !== VERSION || envelope.domain !== DOMAIN || envelope.suite !== SUITE) {
            throw new Error('Unsupported encrypted Documents envelope.');
        }
        const bound = [
            ['object_id', expectedContext.objectId],
            ['role', expectedContext.role],
            ['domain_epoch', expectedContext.domainEpoch],
            ['root_key_id', expectedContext.rootKeyId],
            ['dek_id', expectedContext.dekId]
        ];
        for (const [field, expected] of bound) {
            if (envelope[field] !== expected) throw new Error('Document envelope context mismatch: ' + field + '.');
        }
        const objectNonce = unbase64url(envelope.nonce, 12, 'document nonce');
        const wrapSalt = unbase64url(envelope.wrap_salt, 32, 'DEK wrapping salt');
        const wrapNonce = unbase64url(envelope.wrap_nonce, 12, 'DEK wrapping nonce');
        const wrappedDek = unbase64url(envelope.wrapped_dek, 48, 'wrapped document key');
        const wrappingKey = await deriveWrappingKey(domainRootKey, wrapSalt, expectedContext);
        let dekRaw;
        try {
            dekRaw = await subtle().decrypt({
                name: 'AES-GCM', iv: wrapNonce, additionalData: wrapAad(expectedContext), tagLength: 128
            }, wrappingKey, wrappedDek);
        } catch (_) {
            throw new Error('Unable to unwrap the document data key.');
        }
        if (dekRaw.byteLength !== 32) {
            new Uint8Array(dekRaw).fill(0);
            throw new Error('Invalid document data key.');
        }
        try {
            const dek = await subtle().importKey('raw', dekRaw, { name: 'AES-GCM' }, false, ['decrypt']);
            try {
                return await subtle().decrypt({
                    name: 'AES-GCM', iv: objectNonce, additionalData: objectAad(expectedContext), tagLength: 128
                }, dek, asBytes(ciphertext, 'Document ciphertext'));
            } catch (_) {
                throw new Error('Document authentication failed; its contents or context may have changed.');
            }
        } finally {
            new Uint8Array(dekRaw).fill(0);
        }
    }

    async function deriveRootKeyFromVaultVmk(vaultMasterKey, rootSalt, rootKeyId) {
        const vmk = asBytes(vaultMasterKey, 'Vault Master Key');
        const salt = asBytes(rootSalt, 'Documents root salt');
        if (vmk.byteLength !== 32 || salt.byteLength !== 32) throw new Error('Vault Master Key and Documents root salt must be 32 bytes.');
        if (typeof rootKeyId !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(rootKeyId)) throw new Error('Invalid Documents root-key identifier.');
        const vmkCopy = new Uint8Array(vmk);
        const saltCopy = new Uint8Array(salt);
        try {
            const material = await subtle().importKey('raw', vmkCopy, 'HKDF', false, ['deriveBits']);
            const derived = await subtle().deriveBits({
                name: 'HKDF',
                hash: 'SHA-256',
                salt: saltCopy,
                info: encoder.encode('SentryIQ Documents root key v1|' + rootKeyId)
            }, material, 256);
            return new Uint8Array(derived);
        } finally {
            vmkCopy.fill(0);
            saltCopy.fill(0);
        }
    }

    root.SentryIQDocumentsCrypto = Object.freeze({ encrypt: encrypt, decrypt: decrypt, deriveRootKeyFromVaultVmk: deriveRootKeyFromVaultVmk });
}(typeof window !== 'undefined' ? window : self));
