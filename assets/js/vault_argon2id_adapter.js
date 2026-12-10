(function (root) {
    'use strict';

    function createArgon2id13Adapter(sodiumProvider) {
        if (!sodiumProvider || typeof sodiumProvider !== 'object') {
            throw new TypeError('A loaded libsodium.js sumo provider is required.');
        }
        return async function deriveArgon2id13(passwordBytes, salt, opslimit, memlimit) {
            if (sodiumProvider.ready && typeof sodiumProvider.ready.then === 'function') {
                await sodiumProvider.ready;
            }
            var sodium = sodiumProvider;
            if (typeof sodium.crypto_pwhash !== 'function' ||
                typeof sodium.crypto_pwhash_ALG_ARGON2ID13 !== 'number') {
                throw new Error('libsodium.js sumo Argon2id13 API is unavailable.');
            }
            if (!(passwordBytes instanceof Uint8Array) || passwordBytes.length > 4096 ||
                !(salt instanceof Uint8Array) || salt.length !== 16 ||
                !Number.isSafeInteger(opslimit) || opslimit < 2 || opslimit > 10 ||
                !Number.isSafeInteger(memlimit) || memlimit < 19 * 1024 * 1024 ||
                memlimit > 64 * 1024 * 1024) {
                throw new TypeError('Argon2id13 adapter inputs violate the Vault KDF policy.');
            }
            var key = sodium.crypto_pwhash(
                32,
                passwordBytes,
                salt,
                opslimit,
                memlimit,
                sodium.crypto_pwhash_ALG_ARGON2ID13
            );
            if (!(key instanceof Uint8Array) || key.length !== 32) {
                if (key && typeof sodium.memzero === 'function' && key instanceof Uint8Array) sodium.memzero(key);
                throw new Error('libsodium Argon2id13 returned invalid key material.');
            }
            return key;
        };
    }

    root.SentryIQVaultArgon2id = Object.freeze({ createAdapter: createArgon2id13Adapter });
}(typeof window !== 'undefined' ? window : globalThis));
