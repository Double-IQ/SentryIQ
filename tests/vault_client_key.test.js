'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto, createHmac } = require('node:crypto');
global.window = global;
require('../assets/js/vault_client_key.js');

function b64(bytes) { return Buffer.from(bytes).toString('base64'); }

async function fixture(password, vmk) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const opslimit = 2;
    const memlimit = 19 * 1024 * 1024;
    const derivedBuffers = [];
    // Test-only deterministic KDF stand-in; production must inject a verified Argon2id13 implementation.
    const derive = async (input, kdfSalt, ops, mem) => {
        const output = createHmac('sha256', Buffer.from(kdfSalt))
            .update(Buffer.from(input))
            .update(Buffer.from('test-only:' + ops + ':' + mem))
            .digest();
        derivedBuffers.push(output);
        return output;
    };
    const key = await derive(new TextEncoder().encode(password), salt, opslimit, memlimit);
    const aad = new TextEncoder().encode('SentryIQ VMK password wrap v1');
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']), vmk
    ));
    // The fixture's setup key is separate from the unwrap buffer under test.
    key.fill(0);
    return {
        envelope: { kdf: { name: 'argon2id13', opslimit, memlimit, salt: b64(salt) },
            key_wrap: { version: 1, cipher: 'aes-256-gcm', aad: b64(aad), nonce: b64(nonce),
                ciphertext: b64(encrypted.slice(0, -16)), tag: b64(encrypted.slice(-16)) } },
        derive,
        derivedBuffers
    };
}

test('browser unwraps a VMK with the PHP-compatible password wrap envelope and injected KDF', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const f = await fixture('correct horse battery staple', vmk);
    const actual = await SentryIQVaultClientKey.unwrapVaultKey(f.envelope, 'correct horse battery staple', f.derive);
    assert.deepEqual(Buffer.from(actual), Buffer.from(vmk));
    assert.ok(f.derivedBuffers.every(buffer => buffer.every(byte => byte === 0)),
        'derived key bytes should be cleared after WebCrypto imports the key');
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

async function recoveryFixture(recoveryKey, vmk) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const opslimit = 2;
    const memlimit = 19 * 1024 * 1024;
    const derivedBuffers = [];
    const derive = async (input, kdfSalt, ops, mem) => {
        const output = createHmac('sha256', Buffer.from(kdfSalt))
            .update(Buffer.from(input))
            .update(Buffer.from('recovery-test:' + ops + ':' + mem))
            .digest();
        derivedBuffers.push(output);
        return output;
    };
    const normalized = recoveryKey.replace(/[^A-F0-9]/ig, '').toUpperCase();
    const key = await derive(new TextEncoder().encode(normalized), salt, opslimit, memlimit);
    const aad = new TextEncoder().encode('SentryIQ VMK recovery wrap v1');
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']), vmk
    ));
    key.fill(0);
    return {
        envelope: { recovery_wrap: { version: 1, cipher: 'aes-256-gcm',
            kdf: { name: 'argon2id13', opslimit, memlimit, salt: b64(salt) },
            aad: b64(aad), nonce: b64(nonce),
            ciphertext: b64(encrypted.slice(0, -16)), tag: b64(encrypted.slice(-16)) } },
        derive,
        derivedBuffers
    };
}

test('browser recovery unwrap matches PHP recovery envelope and normalizes grouped key input', async () => {
    const recoveryKey = 'ABCD'.repeat(16);
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const fixture = await recoveryFixture(recoveryKey, vmk);
    const actual = await SentryIQVaultClientKey.unwrapRecoveryKey(
        fixture.envelope, recoveryKey.toLowerCase().match(/.{1,4}/g).join('-'), fixture.derive
    );
    assert.deepEqual(Buffer.from(actual), Buffer.from(vmk));
    assert.ok(fixture.derivedBuffers.every(buffer => buffer.every(byte => byte === 0)),
        'recovery-derived key bytes should be cleared after WebCrypto imports the key');
});

test('browser recovery unwrap rejects wrong key and malformed recovery envelope', async () => {
    const fixture = await recoveryFixture('ABCD'.repeat(16), crypto.getRandomValues(new Uint8Array(32)));
    await assert.rejects(() => SentryIQVaultClientKey.unwrapRecoveryKey(fixture.envelope, 'bad', fixture.derive), /64 hexadecimal/);
    await assert.rejects(() => SentryIQVaultClientKey.unwrapRecoveryKey(fixture.envelope, 'FFFF'.repeat(16), fixture.derive));
    await assert.rejects(() => SentryIQVaultClientKey.unwrapRecoveryKey({}, 'ABCD'.repeat(16), fixture.derive), /missing or unsupported/);
});


test('browser creates PHP-compatible password and recovery wrappers without server-side key derivation', async () => {
    const vmk = webcrypto.getRandomValues(new Uint8Array(32));
    const derivedBuffers = [];
    const derive = async (input, salt, ops, mem) => {
        const output = createHmac('sha256', Buffer.from(salt))
            .update(Buffer.from(input))
            .update(Buffer.from('setup-test:' + ops + ':' + mem))
            .digest();
        derivedBuffers.push(output);
        return output;
    };
    const passwordWrap = await SentryIQVaultClientKey.wrapVaultKey(
        vmk, 'correct horse battery staple', derive, webcrypto
    );
    const recoveryKey = 'A1B2'.repeat(16);
    const recoveryWrap = await SentryIQVaultClientKey.wrapRecoveryKey(
        vmk, recoveryKey, derive, webcrypto
    );
    const envelope = {
        kdf: passwordWrap.kdf,
        key_wrap: passwordWrap.key_wrap,
        recovery_wrap: recoveryWrap
    };
    const passwordUnwrapped = await SentryIQVaultClientKey.unwrapVaultKey(
        envelope, 'correct horse battery staple', derive, webcrypto
    );
    const recoveryUnwrapped = await SentryIQVaultClientKey.unwrapRecoveryKey(
        envelope, recoveryKey, derive, webcrypto
    );
    assert.deepEqual(Buffer.from(passwordUnwrapped), Buffer.from(vmk));
    assert.deepEqual(Buffer.from(recoveryUnwrapped), Buffer.from(vmk));
    assert.equal(passwordWrap.key_wrap.cipher, 'aes-256-gcm');
    assert.equal(recoveryWrap.cipher, 'aes-256-gcm');
    assert.ok(derivedBuffers.every(buffer => buffer.every(byte => byte === 0)));
    passwordUnwrapped.fill(0);
    recoveryUnwrapped.fill(0);
    vmk.fill(0);
});
