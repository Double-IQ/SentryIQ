(function (root) {
    'use strict';

    var INFO = 'SentryIQ passkey vault key';

    function decodeBase64Url(value, expectedLength) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
            throw new TypeError('Invalid passkey key envelope encoding.');
        }
        var padded = value.replace(/-/g, '+').replace(/_/g, '/');
        while (padded.length % 4) padded += '=';
        var raw = atob(padded);
        var bytes = new Uint8Array(raw.length);
        for (var i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        if (expectedLength !== undefined && bytes.length !== expectedLength) {
            throw new TypeError('Invalid passkey key envelope length.');
        }
        return bytes;
    }

    async function unwrapVaultKey(envelope, prfOutput, salt, credentialId, cryptoProvider) {
        var cryptoApi = cryptoProvider || (root.crypto && root.crypto.subtle ? root.crypto : null);
        if (!cryptoApi || !cryptoApi.subtle) throw new Error('Web Crypto is unavailable.');
        if (!envelope || typeof envelope !== 'object') throw new TypeError('Passkey key envelope is missing.');
        var prf = prfOutput instanceof Uint8Array ? prfOutput : new Uint8Array(prfOutput || []);
        if (prf.length !== 32) throw new TypeError('Passkey PRF output must be 32 bytes.');
        if (typeof credentialId !== 'string' || credentialId.length < 16 || credentialId.length > 2048) {
            throw new TypeError('Invalid passkey credential identifier.');
        }
        var nonce = decodeBase64Url(envelope.nonce, 12);
        var tag = decodeBase64Url(envelope.tag, 16);
        var ciphertext = decodeBase64Url(envelope.ciphertext, 32);
        var saltBytes = salt instanceof Uint8Array ? salt : decodeBase64Url(salt, 32);
        if (saltBytes.length !== 32) throw new TypeError('Passkey derivation salt must be 32 bytes.');
        var keyMaterial = await cryptoApi.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
        var wrappingKey = await cryptoApi.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: new TextEncoder().encode(INFO) },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['decrypt']
        );
        var combined = new Uint8Array(ciphertext.length + tag.length);
        combined.set(ciphertext);
        combined.set(tag, ciphertext.length);
        var plain = await cryptoApi.subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(credentialId), tagLength: 128 },
            wrappingKey,
            combined
        );
        var vaultKey = new Uint8Array(plain);
        if (vaultKey.length !== 32) throw new Error('Unwrapped vault key has an invalid length.');
        return vaultKey;
    }

    root.SentryIQPasskeyClientKey = Object.freeze({ unwrapVaultKey: unwrapVaultKey });
}(typeof window !== 'undefined' ? window : globalThis));
