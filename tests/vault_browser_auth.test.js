'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
global.window = global;
require('../assets/js/vault_browser_auth.js');

function fromBase64Url(value) {
    return Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4), 'base64');
}

test('browser VMK challenge proof matches the PHP HKDF/HMAC interoperability vector', async () => {
    const vmk = new Uint8Array(Array.from({ length: 32 }, (_, index) => index));
    const challenge = new Uint8Array(Array.from({ length: 32 }, (_, index) => index + 32));
    const proof = await SentryIQVaultBrowserAuth.createChallengeProof(vmk, challenge, webcrypto);
    assert.deepEqual(Buffer.from(proof), fromBase64Url('jeZUc8lOEUYM-ytyNQsfKK86N_-w4guXtPcu5Bduxw0'));
});

test('browser auth proof rejects malformed VMK and challenge sizes', async () => {
    await assert.rejects(() => SentryIQVaultBrowserAuth.createChallengeProof(new Uint8Array(31), new Uint8Array(32), webcrypto), /32-byte/);
    await assert.rejects(() => SentryIQVaultBrowserAuth.createChallengeProof(new Uint8Array(32), new Uint8Array(31), webcrypto), /32 bytes/);
});

test('browser auth proof does not zero the caller-owned VMK buffer', async () => {
    const vmk = new Uint8Array(32).fill(6);
    await SentryIQVaultBrowserAuth.createChallengeProof(vmk, new Uint8Array(32), webcrypto);
    assert.ok(vmk.every(value => value === 6));
});


test('browser can derive the non-secret verifier for first-run setup', async () => {
    const vmk = new Uint8Array(Array.from({ length: 32 }, (_, index) => index));
    const original = new Uint8Array(vmk);
    const challenge = new Uint8Array(Array.from({ length: 32 }, (_, index) => index + 32));
    const verifier = await SentryIQVaultBrowserAuth.deriveVerifier(vmk, webcrypto);
    const key = await webcrypto.subtle.importKey('raw', verifier, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const expected = new Uint8Array(await webcrypto.subtle.sign('HMAC', key, challenge));
    const proof = await SentryIQVaultBrowserAuth.createChallengeProof(vmk, challenge, webcrypto);
    assert.deepEqual(Buffer.from(proof), Buffer.from(expected));
    assert.deepEqual(Buffer.from(vmk), Buffer.from(original));
    verifier.fill(0);
});
