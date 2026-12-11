'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = globalThis.crypto;
if (!crypto || !crypto.subtle) throw new Error('Node.js Web Crypto is required for Documents tests.');
globalThis.window = globalThis;
globalThis.self = globalThis;

require('../assets/js/documents_crypto.js');
const documents = globalThis.SentryIQDocumentsCrypto;

const context = {
    objectId: 'a'.repeat(32),
    role: 'content',
    domainEpoch: 4,
    rootKeyId: 'documents-root-01',
    dekId: 'document-dek-0001'
};

test('Documents objects encrypt and decrypt with an authenticated, versioned DEK envelope', async () => {
    const rootKey = crypto.getRandomValues(new Uint8Array(32));
    const plaintext = new TextEncoder().encode('private document bytes');
    const encrypted = await documents.encrypt(plaintext, rootKey, context);
    assert.equal(encrypted.envelope.version, 1);
    assert.equal(encrypted.envelope.domain, 'documents');
    assert.equal(encrypted.envelope.suite, 'HKDF-SHA-256+A256GCM');
    assert.notDeepEqual(encrypted.ciphertext, plaintext);
    const decrypted = await documents.decrypt(encrypted.ciphertext, encrypted.envelope, rootKey, context);
    assert.deepEqual(new Uint8Array(decrypted), plaintext);
    const secondContext = { ...context, dekId: 'document-dek-0002' };
    const second = await documents.encrypt(plaintext, rootKey, secondContext);
    assert.notEqual(encrypted.envelope.nonce, second.envelope.nonce);
    assert.notEqual(encrypted.envelope.wrap_nonce, second.envelope.wrap_nonce);
    assert.notEqual(encrypted.envelope.wrapped_dek, second.envelope.wrapped_dek);
    assert.equal(second.envelope.dek_id, secondContext.dekId);
    rootKey.fill(0);
});

test('Documents envelopes reject wrong keys, changed context, malformed lengths and tampering', async () => {
    const rootKey = crypto.getRandomValues(new Uint8Array(32));
    const wrongRootKey = crypto.getRandomValues(new Uint8Array(32));
    const plaintext = new TextEncoder().encode('authenticated document');
    const encrypted = await documents.encrypt(plaintext, rootKey, context);
    await assert.rejects(documents.decrypt(encrypted.ciphertext, encrypted.envelope, wrongRootKey, context), /Unable to unwrap/);
    await assert.rejects(
        documents.decrypt(encrypted.ciphertext, encrypted.envelope, rootKey, { ...context, role: 'metadata' }),
        /context mismatch/
    );
    await assert.rejects(
        documents.decrypt(encrypted.ciphertext, { ...encrypted.envelope, version: 99 }, rootKey, context),
        /Unsupported/
    );
    await assert.rejects(
        documents.decrypt(encrypted.ciphertext, { ...encrypted.envelope, nonce: 'AA' }, rootKey, context),
        /nonce length/
    );
    const changedCiphertext = encrypted.ciphertext.slice();
    changedCiphertext[0] ^= 1;
    await assert.rejects(documents.decrypt(changedCiphertext, encrypted.envelope, rootKey, context), /authentication failed/);
    const changedWrapper = {
        ...encrypted.envelope,
        wrapped_dek: (encrypted.envelope.wrapped_dek[0] === 'A' ? 'B' : 'A') + encrypted.envelope.wrapped_dek.slice(1)
    };
    await assert.rejects(documents.decrypt(encrypted.ciphertext, changedWrapper, rootKey, context), /Unable to unwrap/);
    rootKey.fill(0);
    wrongRootKey.fill(0);
});

test('Documents encryption refuses invalid identifiers, roles, epochs and key sizes', async () => {
    const rootKey = crypto.getRandomValues(new Uint8Array(32));
    const plaintext = new Uint8Array([1, 2, 3]);
    await assert.rejects(documents.encrypt(plaintext, rootKey, { ...context, objectId: 'filename.pdf' }), /identifier/);
    await assert.rejects(documents.encrypt(plaintext, rootKey, { ...context, role: 'original' }), /role/);
    await assert.rejects(documents.encrypt(plaintext, rootKey, { ...context, domainEpoch: 0 }), /epoch/);
    await assert.rejects(documents.encrypt(plaintext, new Uint8Array(16), context), /32 bytes/);
    rootKey.fill(0);
});

test('Documents root key derives from the browser Vault VMK with domain-separated HKDF', async () => {
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const rootKeyId = 'documents-root-key-01';
    const rootOne = await SentryIQDocumentsCrypto.deriveRootKeyFromVaultVmk(vmk, salt, rootKeyId);
    const rootTwo = await SentryIQDocumentsCrypto.deriveRootKeyFromVaultVmk(vmk, salt, rootKeyId);
    assert.equal(rootOne.byteLength, 32);
    assert.deepEqual(Buffer.from(rootOne), Buffer.from(rootTwo));
    const differentId = await SentryIQDocumentsCrypto.deriveRootKeyFromVaultVmk(vmk, salt, 'documents-root-key-02');
    assert.notDeepEqual(Buffer.from(rootOne), Buffer.from(differentId));
    await assert.rejects(SentryIQDocumentsCrypto.deriveRootKeyFromVaultVmk(new Uint8Array(31), salt, rootKeyId), /32 bytes/);
    rootOne.fill(0); rootTwo.fill(0); differentId.fill(0); vmk.fill(0); salt.fill(0);
});
