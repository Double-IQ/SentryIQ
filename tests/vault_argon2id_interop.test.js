'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const sodium = require('../assets/vendor/libsodium.js-0.8.4-sumo.js');
global.window = global;
require('../assets/js/vault_argon2id_adapter.js');

test('vendored libsodium.js Argon2id13 matches the PHP sodium_crypto_pwhash vector', async () => {
    await sodium.ready;
    assert.equal(typeof sodium.crypto_pwhash, 'function');
    assert.equal(sodium.crypto_pwhash_ALG_ARGON2ID13, 2);

    const password = new TextEncoder().encode('SentryIQ interop test 🔐');
    const salt = Uint8Array.from([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    ]);
    const derive = SentryIQVaultArgon2id.createAdapter(sodium);
    const actual = await derive(password, salt, 3, 32 * 1024 * 1024);

    // Generated with PHP sodium_crypto_pwhash(..., ARGON2ID13) using
    // the identical UTF-8 password, salt, opslimit and memlimit.
    assert.equal(
        Buffer.from(actual).toString('hex'),
        '44a4ab4f982d97539ba49b37f9757597003ec053e8d8134ea891212031cd7f3a'
    );
    actual.fill(0);
    password.fill(0);
    salt.fill(0);
});
