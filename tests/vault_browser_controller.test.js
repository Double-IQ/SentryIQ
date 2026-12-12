'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../assets/js/vault_browser_controller.js'), 'utf8');

function harness(options) {
    const settings = options || {};
    const listeners = [];
    let key = null;
    const calls = [];
    const context = {
        Uint8Array,
        ArrayBuffer,
        JSON,
        Object,
        Set,
        Date,
        Error,
        TypeError,
        RangeError,
        fetch: async (url, request) => {
            calls.push({ url, request });
            if (request.method === 'GET') {
                return {
                    ok: true,
                    status: 200,
                    json: async () => ({
                        protocol: 'SENTRYIQ-VAULT-CIPHERTEXT-V1',
                        revision: 'a'.repeat(64),
                        csrf_token: 'test-csrf-token-123456789',
                        envelope: { version: 3, ciphertext: 'opaque' }
                    })
                };
            }
            if (settings.conflict) {
                return { ok: false, status: 409, json: async () => ({ error: 'revision_conflict' }) };
            }
            return {
                ok: true,
                status: 200,
                json: async () => ({ protocol: 'SENTRYIQ-VAULT-CIPHERTEXT-V1', revision: 'b'.repeat(64) })
            };
        },
        document: { querySelector: () => ({ getAttribute: () => 'test-csrf-token-123456789' }) },
        SentryIQVaultKeySession: {
            unlock(value) { key = new Uint8Array(value); value.fill(0); },
            lock(reason) { if (key) key.fill(0); key = null; listeners.forEach(fn => fn({ state: 'locked', reason })); },
            getMasterKey() { return key ? new Uint8Array(key) : null; },
            isUnlocked() { return key !== null; },
            subscribe(fn) { listeners.push(fn); return () => {}; }
        },
        SentryIQVaultRecordsCrypto: {
            decryptVaultRecords: async (envelope, vmk) => {
                if (settings.onDecryptStart) settings.onDecryptStart();
                if (settings.decryptGate) await settings.decryptGate;
                assert.equal(vmk.length, 32);
                return [{ id: 'entry-1', password: 'secret-value' }];
            },
            encryptVaultRecords: async (records, vmk, envelope) => {
                if (settings.onEncryptStart) settings.onEncryptStart();
                if (settings.encryptGate) await settings.encryptGate;
                assert.equal(vmk.length, 32);
                assert.ok(Array.isArray(records));
                return { version: 3, ciphertext: 'replacement-ciphertext', key_wrap: envelope.key_wrap };
            }
        }
    };
    context.window = context;
    vm.runInNewContext(source, context);
    return { controller: context.SentryIQVaultBrowserController, calls, settings };
}

test('browser controller decrypts on client and sends only encrypted replacement records', async () => {
    const { controller, calls } = harness();
    const inputKey = new Uint8Array(32).fill(7);
    const unlocked = await controller.unlock(inputKey);
    assert.equal(inputKey.every(value => value === 0), true);
    assert.equal(unlocked[0].password, 'secret-value');
    const records = controller.getRecords();
    records[0].password = 'updated-secret';
    await controller.saveRecords(records);
    const put = calls.find(call => call.request.method === 'PUT');
    assert.ok(put);
    const body = JSON.parse(put.request.body);
    assert.equal(body.envelope.ciphertext, 'replacement-ciphertext');
    assert.equal(body.revision, 'a'.repeat(64));
    assert.equal(put.request.headers['X-CSRF-Token'], 'test-csrf-token-123456789');
    assert.equal(controller.getRecords()[0].password, 'updated-secret');
    controller.lock('test-lock');
    assert.throws(() => controller.getRecords(), /Vault is locked/);
});

test('browser controller reports stale revision conflicts and does not overwrite the snapshot', async () => {
    const { controller } = harness({ conflict: true });
    await controller.unlock(new Uint8Array(32).fill(8));
    await assert.rejects(controller.saveRecords([{ id: 'new-record' }]), error => error.status === 409);
    assert.equal(controller.getRecords()[0].password, 'secret-value');
    controller.lock('test-lock');
});

test('browser Vault controller exposes bounded add, update, and delete record operations', async () => {
    const { controller, calls } = harness();
    await controller.unlock(new Uint8Array(32).fill(9));
    await controller.addRecord({ id: 'entry-2', label: 'second' });
    await controller.updateRecord('entry-2', { id: 'entry-2', label: 'updated' });
    await controller.deleteRecord('entry-2');
    assert.equal(controller.getRecords().length, 1);
    assert.equal(calls.filter(call => call.request.method === 'PUT').length, 3);
    await assert.rejects(controller.addRecord({ id: 'entry-1' }), /already exists/);
    await assert.rejects(controller.updateRecord('missing', { id: 'missing' }), /not found/);
    await assert.rejects(controller.deleteRecord('missing'), /not found/);
    controller.lock('test-lock');
});


test('a lock during asynchronous decrypt cannot repopulate plaintext', async () => {
    let started;
    let release;
    const decryptStarted = new Promise(resolve => { started = resolve; });
    const decryptGate = new Promise(resolve => { release = resolve; });
    const { controller } = harness({ decryptGate, onDecryptStart: started });
    const pending = controller.unlock(new Uint8Array(32).fill(4));
    await decryptStarted;
    controller.lock('race-lock');
    release();
    await assert.rejects(pending, /Vault locked while loading/);
    assert.throws(() => controller.getRecords(), /Vault is locked/);
});

test('a lock during encryption prevents a pending ciphertext write', async () => {
    let started;
    let release;
    const encryptStarted = new Promise(resolve => { started = resolve; });
    const encryptGate = new Promise(resolve => { release = resolve; });
    const { controller, calls } = harness({ encryptGate, onEncryptStart: started });
    await controller.unlock(new Uint8Array(32).fill(5));
    const pending = controller.saveRecords([{ id: 'entry-1', password: 'late-secret' }]);
    await encryptStarted;
    controller.lock('race-lock');
    release();
    await assert.rejects(pending, /Vault locked during save/);
    assert.equal(calls.some(call => call.request.method === 'PUT'), false);
    assert.throws(() => controller.getRecords(), /Vault is locked/);
});
