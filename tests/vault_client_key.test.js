'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
global.window = global;
require('../assets/js/vault_client_key.js');

function b64(bytes) { return Buffer.from(bytes).toString('base64'); }

async function fixture(password, vmk) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const opslimit = 2;
    const memlimit = 19 * 1024 * 1024;
    // Test-only deterministic KDF stand-in; production must inject a verified Argon2id13 implementation.
    const derive = async (input, kdfSalt, ops, mem) => {
        const material = await crypto.subtle.importKey('raw', input, 'HKDF', false, ['deriveKey']);
        return new Uint8Array(await crypto.subtle.deriveBits(
            { name: 'HKDF', hash: 'SHA-256', salt: kdfSalt, info: new TextEncoder().encode('test-only:' + ops + ':' + mem) },
            material, 256
        ));
    };
    const key = await derive(new TextEncoder().encode(password), salt, opslimit, memlimit);
    const aad = new TextEncoder().encode('SentryIQ VMK password wrap v1');
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']), vmk
    ));
    return {
        envelope: { kdf: { name: 'argon2id13', opslimit, memlimit, salt: b64(salt) },
            key_wrap: { version: 1, cipher: 'aes-256-gcm', aad: b64(aad), nonce: b64(nonce),
                ciphertext: b64(encrypted.slice(0, -16)), tag: b64(encrypted.slice(-16)) } },
        derive
    };
}

test('browser unwraps a VMK with the PHP-compatible password wrap envelope and injected KDF', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const f = await fixture('correct horse battery staple', vmk);
    const actual = await SentryIQVaultClientKey.unwrapVaultKey(f.envelope, 'correct horse battery staple', f.derive);
    assert.deepEqual(Buffer.from(actual), Buffer.from(vmk));
});

test('wrong password fails authenticated unwrap without returning key material', async () => {
    const f = await fixture('correct horse battery staple', crypto.getRandomValues(new Uint8Array(32)));
    await assert.rejects(() => SentryIQVaultClientKey.unwrapVaultKey(f.envelope, 'wrong password', f.derive));
});

test('rejects malformed envelope, KDF policy, AAD and derived-key lengths', async () => {
    const f = await fixture('password', crypto.getRandomValues(new Uint8Array(32)));
    await assert.rejects(() => SentryIQVaultClientKey.unwrapVaultKey({}, 'password', f.derive), TypeError);
    await assert.rejects(() => SentryIQVaultClientKey.unwrapVaultKey({ ...f.envelope, kdf: { ...f.envelope.kdf, memlimit: 1000 } }, 'password', f.derive), /policy/);
    await assert.rejects(() => SentryIQVaultClientKey.unwrapVaultKey({ ...f.envelope, key_wrap: { ...f.envelope.key_wrap, aad: b64(new TextEncoder().encode('bad aad')) } }, 'password', f.derive), /context/);
    await assert.rejects(() => SentryIQVaultClientKey.unwrapVaultKey(f.envelope, 'password', async () => new Uint8Array(31)), /exactly 32/);
});
