'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
global.window = global;
global.crypto = webcrypto;
require('../assets/js/vault_records_crypto.js');

function b64(bytes) { return Buffer.from(bytes).toString('base64'); }

async function makeEnvelope(records, vmk) {
    const kdf = {
        name: 'argon2id13',
        opslimit: 3,
        memlimit: 32 * 1024 * 1024,
        salt: b64(Buffer.from(Array.from({ length: 16 }, (_, i) => i)))
    };
    const aadText = JSON.stringify({
        version: 3,
        kdf,
        cipher: { name: 'aes-256-gcm', nonce_bytes: 12, tag_bytes: 16 }
    });
    const aad = new TextEncoder().encode(aadText);
    const nonce = Uint8Array.from({ length: 12 }, (_, i) => 31 - i);
    const key = await crypto.subtle.importKey('raw', vmk, 'AES-GCM', false, ['encrypt']);
    const sealed = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        key,
        new TextEncoder().encode(JSON.stringify(records))
    ));
    return {
        version: 3,
        kdf,
        key_wrap: { version: 1, cipher: 'aes-256-gcm', aad: 'dGVzdA==', nonce: 'AAAAAAAAAAAAAAAA', tag: 'AAAAAAAAAAAAAAAAAAAAAA==', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' },
        recovery_wrap: { fixture: true },
        cipher: { name: 'aes-256-gcm', nonce_bytes: 12, tag_bytes: 16 },
        aad: b64(aad),
        nonce: b64(nonce),
        tag: b64(sealed.slice(-16)),
        ciphertext: b64(sealed.slice(0, -16))
    };
}

test('decrypts the existing PHP Vault v3 payload shape and preserves wrapper metadata on write', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const records = [
        { id: 'entry-1', label: 'Email', username: 'alice', password: 'secret', url: 'https://example.com', notes: 'personal' },
        { id: 'sys_config_node', type: 'system_config', categories: ['Personal'], folders: { Personal: ['Finance'] } }
    ];
    const envelope = await makeEnvelope(records, vmk);
    const actual = await SentryIQVaultRecordsCrypto.decryptVaultRecords(envelope, vmk);
    assert.deepEqual(actual, records);

    const changed = await SentryIQVaultRecordsCrypto.encryptVaultRecords(records, vmk, envelope);
    assert.deepEqual(changed.key_wrap, envelope.key_wrap);
    assert.deepEqual(changed.recovery_wrap, envelope.recovery_wrap);
    assert.notEqual(changed.nonce, envelope.nonce);
    assert.deepEqual(await SentryIQVaultRecordsCrypto.decryptVaultRecords(changed, vmk), records);
});

test('wrong VMK and authenticated payload tampering fail closed', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const envelope = await makeEnvelope([{ id: 'x' }], vmk);
    await assert.rejects(() => SentryIQVaultRecordsCrypto.decryptVaultRecords(envelope, crypto.getRandomValues(new Uint8Array(32))), /authentication_failed/);
    const tampered = { ...envelope, ciphertext: b64(Buffer.from(envelope.ciphertext, 'base64').map((byte, index) => index === 0 ? byte ^ 1 : byte)) };
    await assert.rejects(() => SentryIQVaultRecordsCrypto.decryptVaultRecords(tampered, vmk), /authentication_failed/);
});

test('rejects invalid AAD, KDF policy, non-canonical Base64 and non-array payloads', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const envelope = await makeEnvelope([], vmk);
    await assert.rejects(() => SentryIQVaultRecordsCrypto.decryptVaultRecords({ ...envelope, aad: b64(Buffer.from('wrong')) }, vmk), /aad_mismatch/);
    await assert.rejects(() => SentryIQVaultRecordsCrypto.decryptVaultRecords({ ...envelope, kdf: { ...envelope.kdf, memlimit: 1024 } }, vmk), /kdf_policy_invalid/);
    await assert.rejects(() => SentryIQVaultRecordsCrypto.decryptVaultRecords({ ...envelope, nonce: envelope.nonce.replace(/=$/, '') }, vmk), /base64_invalid/);
    const objectPayload = await makeEnvelope({ not: 'an array' }, vmk);
    await assert.rejects(() => SentryIQVaultRecordsCrypto.decryptVaultRecords(objectPayload, vmk), /payload_not_array/);
});
