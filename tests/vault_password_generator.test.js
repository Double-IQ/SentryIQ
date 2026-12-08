'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
if (!globalThis.crypto) globalThis.crypto = require('node:crypto').webcrypto;
const { generateVaultPassword } = require('../assets/js/vault_password_generator.js');

test('generates strong 24-character passwords with all required classes', () => {
    for (let i = 0; i < 100; i++) {
        const password = generateVaultPassword();
        assert.equal(password.length, 24);
        assert.match(password, /^[A-Za-z0-9!@#$%^&*()\-_=+\[\]{};:,.?]+$/);
        assert.match(password, /[A-Z]/);
        assert.match(password, /[a-z]/);
        assert.match(password, /[0-9]/);
        assert.match(password, /[!@#$%^&*()\-_=+\[\]{};:,.?]/);
    }
});

test('supports lengths from 16 to 64 and rejects invalid requests', () => {
    assert.equal(generateVaultPassword(16).length, 16);
    assert.equal(generateVaultPassword(64).length, 64);
    assert.throws(() => generateVaultPassword(15), RangeError);
    assert.throws(() => generateVaultPassword(65), RangeError);
    assert.throws(() => generateVaultPassword(24.5), RangeError);
});
