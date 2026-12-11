'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { webcrypto } = require('node:crypto');
global.window = global;
require('../assets/js/passkey_client_key.js');

function b64url(bytes) {
    return Buffer.from(bytes).toString('base64url');
}

async function makePhpCompatibleWrap(vmk, prf, salt, credentialId) {
    const material = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('SentryIQ passkey vault key') },
        material, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
    );
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(credentialId), tagLength: 128 },
        key, vmk
    ));
    return {
        nonce: b64url(nonce),
        ciphertext: b64url(encrypted.slice(0, -16)),
        tag: b64url(encrypted.slice(-16))
    };
}

test('browser unwraps the existing PHP-compatible passkey VMK envelope', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const credentialId = b64url(crypto.getRandomValues(new Uint8Array(24)));
    const wrap = await makePhpCompatibleWrap(vmk, prf, salt, credentialId);
    const actual = await SentryIQPasskeyClientKey.unwrapVaultKey(wrap, prf, salt, credentialId);
    assert.deepEqual(Buffer.from(actual), Buffer.from(vmk));
});

test('wrong PRF, salt, or credential context fails authenticated unwrap', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const credentialId = b64url(crypto.getRandomValues(new Uint8Array(24)));
    const wrap = await makePhpCompatibleWrap(vmk, prf, salt, credentialId);
    await assert.rejects(() => SentryIQPasskeyClientKey.unwrapVaultKey(wrap, crypto.getRandomValues(new Uint8Array(32)), salt, credentialId));
    await assert.rejects(() => SentryIQPasskeyClientKey.unwrapVaultKey(wrap, prf, crypto.getRandomValues(new Uint8Array(32)), credentialId));
    await assert.rejects(() => SentryIQPasskeyClientKey.unwrapVaultKey(wrap, prf, salt, credentialId + 'x'));
});

test('rejects malformed passkey wrap fields and wrong key-material lengths', async () => {
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const credentialId = b64url(crypto.getRandomValues(new Uint8Array(24)));
    const envelope = { nonce: b64url(new Uint8Array(12)), tag: b64url(new Uint8Array(16)), ciphertext: b64url(new Uint8Array(32)) };
    await assert.rejects(() => SentryIQPasskeyClientKey.unwrapVaultKey({ ...envelope, nonce: 'bad!' }, prf, salt, credentialId), TypeError);
    await assert.rejects(() => SentryIQPasskeyClientKey.unwrapVaultKey(envelope, new Uint8Array(31), salt, credentialId), TypeError);
    await assert.rejects(() => SentryIQPasskeyClientKey.unwrapVaultKey(envelope, prf, salt, 'short'), TypeError);
});

test('browser can create the PHP-compatible passkey VMK wrap without sending PRF or VMK to PHP', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const prfOriginal = new Uint8Array(prf);
    const credentialId = b64url(crypto.getRandomValues(new Uint8Array(24)));
    const wrap = await SentryIQPasskeyClientKey.wrapVaultKey(vmk, prf, salt, credentialId);
    assert.equal(Buffer.from(wrap.nonce, 'base64url').length, 12);
    assert.equal(Buffer.from(wrap.ciphertext, 'base64url').length, 32);
    assert.equal(Buffer.from(wrap.tag, 'base64url').length, 16);
    const actual = await SentryIQPasskeyClientKey.unwrapVaultKey(wrap, prf, salt, credentialId);
    assert.deepEqual(Buffer.from(actual), Buffer.from(vmk));
    assert.deepEqual(Buffer.from(prf), Buffer.from(prfOriginal), 'Caller-owned PRF output remains unchanged.');
    vmk.fill(0); prf.fill(0); salt.fill(0); actual.fill(0);
});
