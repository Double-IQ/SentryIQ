(function (root) {
    'use strict';

    var AUTH_INFO = 'SentryIQ browser login verifier v1';
    var AUTH_SALT = 'SentryIQ browser auth salt v1';

    async function createChallengeProof(masterKey, challenge, cryptoProvider) {
        var cryptoApi = cryptoProvider || (root.crypto && root.crypto.subtle ? root.crypto : null);
        if (!cryptoApi || !cryptoApi.subtle) throw new Error('Web Crypto is unavailable.');
        if (!(masterKey instanceof Uint8Array) || masterKey.length !== 32) {
            throw new TypeError('Vault Master Key must be a 32-byte Uint8Array.');
        }
        if (!(challenge instanceof Uint8Array) || challenge.length !== 32) {
            throw new TypeError('Browser authentication challenge must be 32 bytes.');
        }
        var keyCopy = new Uint8Array(masterKey);
        var verifier = null;
        try {
            var keyMaterial = await cryptoApi.subtle.importKey('raw', keyCopy, 'HKDF', false, ['deriveBits']);
            verifier = new Uint8Array(await cryptoApi.subtle.deriveBits({
                name: 'HKDF',
                hash: 'SHA-256',
                salt: new TextEncoder().encode(AUTH_SALT),
                info: new TextEncoder().encode(AUTH_INFO)
            }, keyMaterial, 256));
            var signingKey = await cryptoApi.subtle.importKey('raw', verifier, {
                name: 'HMAC', hash: 'SHA-256'
            }, false, ['sign']);
            return new Uint8Array(await cryptoApi.subtle.sign('HMAC', signingKey, challenge));
        } finally {
            keyCopy.fill(0);
            if (verifier) verifier.fill(0);
        }
    }

    root.SentryIQVaultBrowserAuth = Object.freeze({ createChallengeProof: createChallengeProof });
}(typeof window !== 'undefined' ? window : globalThis));
