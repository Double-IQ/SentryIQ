/* Browser-side reader/writer for the existing Vault v3 record payload envelope.
 * This is a crypto primitive only: it does not change login, PHP sessions, or CRUD routes.
 */
(function (root) {
    'use strict';

    var VERSION = 3;
    var NONCE_BYTES = 12;
    var TAG_BYTES = 16;
    var KEY_BYTES = 32;
    var MIN_OPSLIMIT = 2;
    var MAX_OPSLIMIT = 10;
    var MIN_MEMLIMIT = 19 * 1024 * 1024;
    var MAX_MEMLIMIT = 64 * 1024 * 1024;
    var encoder = new TextEncoder();
    var decoder = new TextDecoder('utf-8', { fatal: true });

    function fail(message) {
        throw new Error('vault_records_crypto:' + message);
    }

    function bytesFromBase64(value, exactLength) {
        if (typeof value !== 'string' || value === '' || value.length % 4 !== 0 ||
            !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
            fail('base64_invalid');
        }
        var binary;
        try { binary = atob(value); } catch (_) { fail('base64_invalid'); }
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        if (btoa(binary) !== value || (exactLength && bytes.length !== exactLength)) fail('base64_length_or_canonicality');
        return bytes;
    }

    function base64FromBytes(bytes) {
        var binary = '';
        for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary);
    }

    function validateKey(key) {
        if (!(key instanceof Uint8Array) || key.byteLength !== KEY_BYTES) fail('vmk_invalid');
    }

    function validateKdf(kdf) {
        if (!kdf || typeof kdf !== 'object' || Array.isArray(kdf) ||
            kdf.name !== 'argon2id13' ||
            !Number.isSafeInteger(kdf.opslimit) || kdf.opslimit < MIN_OPSLIMIT || kdf.opslimit > MAX_OPSLIMIT ||
            !Number.isSafeInteger(kdf.memlimit) || kdf.memlimit < MIN_MEMLIMIT || kdf.memlimit > MAX_MEMLIMIT) {
            fail('kdf_policy_invalid');
        }
        bytesFromBase64(kdf.salt, 16);
        return { name: 'argon2id13', opslimit: kdf.opslimit, memlimit: kdf.memlimit, salt: kdf.salt };
    }

    function canonicalAad(kdf) {
        return JSON.stringify({
            version: VERSION,
            kdf: kdf,
            cipher: { name: 'aes-256-gcm', nonce_bytes: NONCE_BYTES, tag_bytes: TAG_BYTES }
        });
    }

    function validateEnvelope(envelope) {
        if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) ||
            envelope.version !== VERSION ||
            !envelope.cipher || envelope.cipher.name !== 'aes-256-gcm' ||
            envelope.cipher.nonce_bytes !== NONCE_BYTES ||
            envelope.cipher.tag_bytes !== TAG_BYTES) {
            fail('envelope_header_invalid');
        }
        var kdf = validateKdf(envelope.kdf);
        var aad = bytesFromBase64(envelope.aad);
        var expectedAad = encoder.encode(canonicalAad(kdf));
        if (aad.length !== expectedAad.length || expectedAad.some(function (value, index) { return value !== aad[index]; })) {
            fail('aad_mismatch');
        }
        var nonce = bytesFromBase64(envelope.nonce, NONCE_BYTES);
        var tag = bytesFromBase64(envelope.tag, TAG_BYTES);
        var ciphertext = bytesFromBase64(envelope.ciphertext);
        if (ciphertext.length === 0 || ciphertext.length > 32 * 1024 * 1024) fail('ciphertext_size_invalid');
        return { kdf: kdf, aad: aad, nonce: nonce, tag: tag, ciphertext: ciphertext };
    }

    async function importVmk(vmk, usage) {
        validateKey(vmk);
        return root.crypto.subtle.importKey('raw', vmk, { name: 'AES-GCM' }, false, [usage]);
    }

    async function decryptVaultRecords(envelope, vmk) {
        var parts = validateEnvelope(envelope);
        var key = await importVmk(vmk, 'decrypt');
        var combined = new Uint8Array(parts.ciphertext.length + parts.tag.length);
        combined.set(parts.ciphertext, 0);
        combined.set(parts.tag, parts.ciphertext.length);
        var plaintext;
        try {
            plaintext = await root.crypto.subtle.decrypt({
                name: 'AES-GCM', iv: parts.nonce, additionalData: parts.aad, tagLength: 128
            }, key, combined);
        } catch (_) {
            fail('authentication_failed');
        }
        var records;
        try {
            records = JSON.parse(decoder.decode(plaintext));
            if (!Array.isArray(records)) fail('payload_not_array');
            return records;
        } catch (error) {
            if (error && String(error.message || '').indexOf('vault_records_crypto:') === 0) throw error;
            fail('payload_json_invalid');
        } finally {
            new Uint8Array(plaintext).fill(0);
        }
    }

    async function encryptInitialVaultRecords(records, vmk, kdfInput, keyWrap, recoveryWrap) {
        if (!Array.isArray(records)) fail('payload_not_array');
        var kdf = validateKdf(kdfInput);
        if (!keyWrap || typeof keyWrap !== 'object' || !recoveryWrap || typeof recoveryWrap !== 'object') {
            fail('initial_key_wrappers_missing');
        }
        var key = await importVmk(vmk, 'encrypt');
        var plaintext = encoder.encode(JSON.stringify(records));
        if (plaintext.length === 0 || plaintext.length > 32 * 1024 * 1024) fail('payload_size_invalid');
        var nonce = root.crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
        var aad = encoder.encode(canonicalAad(kdf));
        var sealed;
        try {
            sealed = new Uint8Array(await root.crypto.subtle.encrypt({
                name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128
            }, key, plaintext));
        } finally {
            plaintext.fill(0);
        }
        if (sealed.length <= TAG_BYTES) fail('encryption_failed');
        return {
            version: VERSION,
            kdf: kdf,
            cipher: { name: 'aes-256-gcm', nonce_bytes: NONCE_BYTES, tag_bytes: TAG_BYTES },
            key_wrap: keyWrap,
            recovery_wrap: recoveryWrap,
            aad: base64FromBytes(aad),
            nonce: base64FromBytes(nonce),
            tag: base64FromBytes(sealed.slice(sealed.length - TAG_BYTES)),
            ciphertext: base64FromBytes(sealed.slice(0, sealed.length - TAG_BYTES))
        };
    }

    async function encryptVaultRecords(records, vmk, envelope) {
        if (!Array.isArray(records)) fail('payload_not_array');
        var parts = validateEnvelope(envelope);
        var key = await importVmk(vmk, 'encrypt');
        var plaintext = encoder.encode(JSON.stringify(records));
        if (plaintext.length === 0 || plaintext.length > 32 * 1024 * 1024) fail('payload_size_invalid');
        var nonce = root.crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
        var aad = encoder.encode(canonicalAad(parts.kdf));
        var sealed;
        try {
            sealed = new Uint8Array(await root.crypto.subtle.encrypt({
                name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128
            }, key, plaintext));
        } finally {
            plaintext.fill(0);
        }
        if (sealed.length <= TAG_BYTES) fail('encryption_failed');
        var ciphertext = sealed.slice(0, sealed.length - TAG_BYTES);
        var tag = sealed.slice(sealed.length - TAG_BYTES);
        var output = Object.assign({}, envelope, {
            version: VERSION,
            kdf: parts.kdf,
            cipher: { name: 'aes-256-gcm', nonce_bytes: NONCE_BYTES, tag_bytes: TAG_BYTES },
            aad: base64FromBytes(aad),
            nonce: base64FromBytes(nonce),
            tag: base64FromBytes(tag),
            ciphertext: base64FromBytes(ciphertext)
        });
        return output;
    }

    root.SentryIQVaultRecordsCrypto = Object.freeze({
        decryptVaultRecords: decryptVaultRecords,
        encryptVaultRecords: encryptVaultRecords,
        encryptInitialVaultRecords: encryptInitialVaultRecords
    });
}(typeof globalThis !== 'undefined' ? globalThis : window));
