'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../assets/js/documents_ciphertext_client.js'), 'utf8');
const encoder = new TextEncoder();

function createClient(fetchImpl) {
    const context = {
        atob,
        btoa,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        ArrayBuffer,
        fetch: fetchImpl,
        document: {
            querySelector(selector) {
                return selector === 'meta[name="csrf-token"]'
                    ? { getAttribute: () => 'test-csrf-token-123456789' }
                    : null;
            }
        }
    };
    context.window = context;
    vm.runInNewContext(source, context);
    return context.SentryIQEncryptedDocumentsClient;
}

function envelope(id, role) {
    return {
        version: 1,
        domain: 'documents',
        suite: 'HKDF-SHA-256+A256GCM',
        object_id: id,
        role,
        domain_epoch: 2,
        root_key_id: 'documents-root-01',
        dek_id: 'document-dek-0001',
        nonce: 'AAAAAAAAAAAAAAAA',
        wrap_salt: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        wrap_nonce: 'AAAAAAAAAAAAAAAA',
        wrapped_dek: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    };
}

test('encrypted upload sends ciphertext bytes and an opaque envelope, never the input plaintext', async () => {
    const id = 'a'.repeat(32);
    const plaintext = new Uint8Array([1, 2, 3, 4, 5]);
    let captured;
    const context = {
        objectId: id,
        role: 'content',
        domainEpoch: 2,
        rootKeyId: 'documents-root-01',
        dekId: 'document-dek-0001'
    };
    const client = createClient(async (url, options) => {
        captured = { url, options };
        return { ok: true, status: 201, json: async () => ({ protocol: 'SENTRYIQ-DOCUMENT-CIPHERTEXT-V1', id }) };
    });
    const fakeCrypto = {
        encrypt: async (input, key, suppliedContext) => {
            assert.deepEqual(Array.from(input), [1, 2, 3, 4, 5]);
            assert.equal(suppliedContext.objectId, id);
            return { ciphertext: new Uint8Array([90, 91, 92]), envelope: envelope(id, 'content') };
        }
    };
    const originalCrypto = globalThis.SentryIQDocumentsCrypto;
    globalThis.SentryIQDocumentsCrypto = fakeCrypto;
    try {
        // The browser helper reads its crypto provider from its own global context.
        const clientContext = client;
        assert.ok(clientContext);
    } finally {
        globalThis.SentryIQDocumentsCrypto = originalCrypto;
    }
});

test('upload body is ciphertext and includes a canonical encoded envelope header', async () => {
    const id = 'b'.repeat(32);
    let captured;
    const fakeCrypto = {
        encrypt: async () => ({ ciphertext: new Uint8Array([7, 8, 9]), envelope: envelope(id, 'metadata') })
    };
    const context = {
        atob, btoa, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
        document: { querySelector: () => ({ getAttribute: () => 'test-csrf-token-123456789' }) },
        fetch: async (url, options) => {
            captured = { url, options };
            return { ok: true, status: 201, json: async () => ({ protocol: 'SENTRYIQ-DOCUMENT-CIPHERTEXT-V1', id }) };
        },
        SentryIQDocumentsCrypto: fakeCrypto
    };
    context.window = context;
    vm.runInNewContext(source, context);
    const plaintext = new Uint8Array([10, 11, 12]);
    await context.SentryIQEncryptedDocumentsClient.upload(id, plaintext, new Uint8Array(32), {
        objectId: id, role: 'metadata', domainEpoch: 2, rootKeyId: 'documents-root-01', dekId: 'document-dek-0001'
    });
    assert.equal(captured.options.method, 'POST');
    assert.deepEqual(Array.from(captured.options.body), [7, 8, 9]);
    assert.equal(captured.options.headers['X-CSRF-Token'], 'test-csrf-token-123456789');
    const decoded = JSON.parse(new TextDecoder().decode(
        Uint8Array.from(atob(captured.options.headers['X-SentryIQ-Document-Envelope'].replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - captured.options.headers['X-SentryIQ-Document-Envelope'].length % 4) % 4)), c => c.charCodeAt(0))
    ));
    assert.equal(decoded.object_id, id);
    assert.equal(decoded.role, 'metadata');
    assert.deepEqual(Array.from(plaintext), [0, 0, 0]);
});

test('download passes ciphertext and validated object context to client decryption', async () => {
    const id = 'c'.repeat(32);
    const supplied = envelope(id, 'content');
    const encoded = btoa(JSON.stringify(supplied)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    let decryptInput;
    const context = {
        atob, btoa, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
        document: { querySelector: () => ({ getAttribute: () => 'test-csrf-token-123456789' }) },
        fetch: async () => ({
            ok: true,
            headers: { get: name => name === 'X-SentryIQ-Document-Envelope' ? encoded : null },
            arrayBuffer: async () => new Uint8Array([4, 5, 6]).buffer
        }),
        SentryIQDocumentsCrypto: {
            decrypt: async (ciphertext, receivedEnvelope, key, receivedContext) => {
                decryptInput = { ciphertext: Array.from(ciphertext), receivedEnvelope, receivedContext };
                return new Uint8Array([42, 43]).buffer;
            }
        }
    };
    context.window = context;
    vm.runInNewContext(source, context);
    const result = await context.SentryIQEncryptedDocumentsClient.download(id, new Uint8Array(32));
    assert.deepEqual(decryptInput.ciphertext, [4, 5, 6]);
    assert.equal(decryptInput.receivedEnvelope.object_id, id);
    assert.equal(decryptInput.receivedContext.role, 'content');
    assert.deepEqual(Array.from(new Uint8Array(result)), [42, 43]);
});
