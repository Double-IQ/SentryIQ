(function (root) {
    'use strict';

    var WRAP_AAD = 'SentryIQ VMK password wrap v1';
    var SALT_BYTES = 16;
    var KEY_BYTES = 32;
    var NONCE_BYTES = 12;
    var TAG_BYTES = 16;
    var MIN_OPS = 2;
    var MAX_OPS = 10;
    var MIN_MEM = 19 * 1024 * 1024;
    var MAX_MEM = 64 * 1024 * 1024;

    function decodeBase64(value, expectedLength) {
        if (typeof value !== 'string' || value.length === 0 || value.length > 4096 ||
            !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
            throw new TypeError('Invalid password key-wrap Base64.');
        }
        var raw = atob(value);
        var bytes = new Uint8Array(raw.length);
        for (var i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        if (btoa(raw) !== value || (expectedLength !== undefined && bytes.length !== expectedLength)) {
            throw new TypeError('Invalid password key-wrap length or encoding.');
        }
        return bytes;
    }

    async function unwrapVaultKey(envelope, password, argon2idDerive, cryptoProvider) {
        var cryptoApi = cryptoProvider || (root.crypto && root.crypto.subtle ? root.crypto : null);
        if (!cryptoApi || !cryptoApi.subtle) throw new Error('Web Crypto is unavailable.');
        if (!envelope || typeof envelope !== 'object' || !envelope.kdf || !envelope.key_wrap) {
            throw new TypeError('Vault password key-wrap envelope is missing.');
        }
        if (typeof password !== 'string' || password.length < 1 || password.length > 4096) {
            throw new TypeError('Vault password is invalid.');
        }
        if (typeof argon2idDerive !== 'function') {
            throw new TypeError('A compatible Argon2id13 browser implementation is required.');
        }

        var kdf = envelope.kdf;
        if (kdf.name !== 'argon2id13' || !Number.isSafeInteger(kdf.opslimit) ||
            !Number.isSafeInteger(kdf.memlimit) || kdf.opslimit < MIN_OPS ||
            kdf.opslimit > MAX_OPS || kdf.memlimit < MIN_MEM || kdf.memlimit > MAX_MEM) {
            throw new TypeError('Vault Argon2id parameters are outside the approved policy.');
        }
        var salt = decodeBase64(kdf.salt, SALT_BYTES);
        var wrap = envelope.key_wrap;
        if (wrap.version !== 1 || wrap.cipher !== 'aes-256-gcm') {
            throw new TypeError('Unsupported Vault VMK wrap format.');
        }
        var aad = decodeBase64(wrap.aad);
        if (new TextDecoder().decode(aad) !== WRAP_AAD) {
            throw new TypeError('Vault VMK wrap authentication context is invalid.');
        }
        var nonce = decodeBase64(wrap.nonce, NONCE_BYTES);
        var tag = decodeBase64(wrap.tag, TAG_BYTES);
        var ciphertext = decodeBase64(wrap.ciphertext, KEY_BYTES);
        var passwordBytes = new TextEncoder().encode(password);
        var derivedKey = null;
        var imported;
        try {
            var derived = await argon2idDerive(passwordBytes, salt, kdf.opslimit, kdf.memlimit);
            if (!(derived instanceof Uint8Array) || derived.length !== KEY_BYTES) {
                throw new TypeError('Argon2id must return a Uint8Array of exactly 32 bytes.');
            }
            derivedKey = derived;
            imported = await cryptoApi.subtle.importKey('raw', derivedKey, 'AES-GCM', false, ['decrypt']);
        } finally {
            // Minimize the lifetime of password and derived-key bytes in JS-managed memory.
            passwordBytes.fill(0);
            if (derivedKey) derivedKey.fill(0);
        }
        var combined = new Uint8Array(ciphertext.length + tag.length);
        combined.set(ciphertext);
        combined.set(tag, ciphertext.length);
        var plaintext = await cryptoApi.subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
            imported,
            combined
        );
        var vmk = new Uint8Array(plaintext);
        if (vmk.length !== KEY_BYTES) throw new Error('Unwrapped Vault Master Key has invalid length.');
        return vmk;
    }

    async function unwrapRecoveryKey(envelope, recoveryKey, argon2idDerive, cryptoProvider) {
        var cryptoApi = cryptoProvider || (root.crypto && root.crypto.subtle ? root.crypto : null);
        if (!cryptoApi || !cryptoApi.subtle) throw new Error('Web Crypto is unavailable.');
        var wrap = envelope && envelope.recovery_wrap;
        if (!wrap || typeof wrap !== 'object' || Array.isArray(wrap) ||
            wrap.version !== 1 || wrap.cipher !== 'aes-256-gcm' || !wrap.kdf) {
            throw new TypeError('Vault recovery key-wrap envelope is missing or unsupported.');
        }
        if (typeof recoveryKey !== 'string' || recoveryKey.length > 256 ||
            typeof argon2idDerive !== 'function') {
            throw new TypeError('Vault recovery key or Argon2id adapter is invalid.');
        }
        var normalized = recoveryKey.replace(/[^A-F0-9]/ig, '').toUpperCase();
        if (!/^[A-F0-9]{64}$/.test(normalized)) throw new TypeError('Recovery key must contain 64 hexadecimal characters.');
        var kdf = wrap.kdf;
        if (kdf.name !== 'argon2id13' || !Number.isSafeInteger(kdf.opslimit) ||
            !Number.isSafeInteger(kdf.memlimit) || kdf.opslimit < MIN_OPS ||
            kdf.opslimit > MAX_OPS || kdf.memlimit < MIN_MEM || kdf.memlimit > MAX_MEM) {
            throw new TypeError('Vault recovery Argon2id parameters are outside the approved policy.');
        }
        var salt = decodeBase64(kdf.salt, SALT_BYTES);
        var aad = decodeBase64(wrap.aad);
        if (new TextDecoder().decode(aad) !== 'SentryIQ VMK recovery wrap v1') {
            throw new TypeError('Vault recovery wrap authentication context is invalid.');
        }
        var nonce = decodeBase64(wrap.nonce, NONCE_BYTES);
        var tag = decodeBase64(wrap.tag, TAG_BYTES);
        var ciphertext = decodeBase64(wrap.ciphertext, KEY_BYTES);
        var recoveryBytes = new TextEncoder().encode(normalized);
        var derivedKey = null;
        var imported;
        try {
            var derived = await argon2idDerive(recoveryBytes, salt, kdf.opslimit, kdf.memlimit);
            if (!(derived instanceof Uint8Array) || derived.length !== KEY_BYTES) {
                throw new TypeError('Argon2id must return a Uint8Array of exactly 32 bytes.');
            }
            derivedKey = derived;
            imported = await cryptoApi.subtle.importKey('raw', derivedKey, 'AES-GCM', false, ['decrypt']);
        } finally {
            recoveryBytes.fill(0);
            if (derivedKey) derivedKey.fill(0);
        }
        var combined = new Uint8Array(ciphertext.length + tag.length);
        combined.set(ciphertext);
        combined.set(tag, ciphertext.length);
        var plaintext = await cryptoApi.subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
            imported,
            combined
        );
        var vmk = new Uint8Array(plaintext);
        if (vmk.length !== KEY_BYTES) throw new Error('Recovered Vault Master Key has invalid length.');
        return vmk;
    }

    root.SentryIQVaultClientKey = Object.freeze({ unwrapVaultKey: unwrapVaultKey, unwrapRecoveryKey: unwrapRecoveryKey });
}(typeof window !== 'undefined' ? window : globalThis));
