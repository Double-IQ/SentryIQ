'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
require('../assets/js/vault_argon2id_adapter.js');

test('adapts the libsodium.js sumo crypto_pwhash API to the Vault KDF contract', async () => {
    const password = new Uint8Array([112, 119]);
    const salt = new Uint8Array(16);
    const expected = new Uint8Array(32);
    let call;
    const sodium = {
        ready: Promise.resolve(),
        crypto_pwhash_ALG_ARGON2ID13: 2,
        crypto_pwhash: (...args) => { call = args; return expected; }
    };
    const derive = SentryIQVaultArgon2id.createAdapter(sodium);
    assert.equal(await derive(password, salt, 3, 64 * 1024 * 1024), expected);
    assert.deepEqual(call, [32, password, salt, 3, 64 * 1024 * 1024, 2]);
});

test('fails closed when libsodium sumo Argon2id13 is unavailable or policy inputs are invalid', async () => {
    assert.throws(() => SentryIQVaultArgon2id.createAdapter(null), TypeError);
    const derive = SentryIQVaultArgon2id.createAdapter({ crypto_pwhash: () => new Uint8Array(32) });
    await assert.rejects(() => derive(new Uint8Array(1), new Uint8Array(16), 3, 64 * 1024 * 1024), /API is unavailable/);
    const sodium = { crypto_pwhash_ALG_ARGON2ID13: 2, crypto_pwhash: () => new Uint8Array(31) };
    const valid = SentryIQVaultArgon2id.createAdapter(sodium);
    await assert.rejects(() => valid(new Uint8Array(1), new Uint8Array(16), 1, 64 * 1024 * 1024), /policy/);
    await assert.rejects(() => valid(new Uint8Array(1), new Uint8Array(16), 3, 1000), /policy/);
    await assert.rejects(() => valid(new Uint8Array(1), new Uint8Array(16), 3, 64 * 1024 * 1024), /invalid key material/);
});
