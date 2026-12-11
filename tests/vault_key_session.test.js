'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

class EventTargetStub {
    constructor() { this.listeners = new Map(); }
    addEventListener(name, callback) {
        if (!this.listeners.has(name)) this.listeners.set(name, new Set());
        this.listeners.get(name).add(callback);
    }
    dispatch(name) {
        for (const callback of this.listeners.get(name) || []) callback({ type: name });
    }
}
const windowStub = new EventTargetStub();
windowStub.setTimeout = setTimeout;
windowStub.clearTimeout = clearTimeout;
global.window = windowStub;
require('../assets/js/vault_key_session.js');

const api = windowStub.SentryIQVaultKeySession;
const key = () => new Uint8Array(Array.from({ length: 32 }, (_, i) => i + 1));

test('stores a private VMK copy and returns independent caller copies', () => {
    const supplied = key();
    api.unlock(supplied, { ttlMs: 5000 });
    supplied.fill(0);
    const first = api.getMasterKey();
    assert.equal(first.length, 32);
    assert.equal(first[0], 1);
    first.fill(0);
    assert.equal(api.getMasterKey()[0], 1);
    api.lock('test-cleanup');
    assert.equal(api.getMasterKey(), null);
});

test('rejects invalid key material and unsafe session lifetimes', () => {
    assert.throws(() => api.unlock(new Uint8Array(31)), /32-byte/);
    assert.throws(() => api.unlock(key(), { ttlMs: 999 }), /lifetime/);
    assert.throws(() => api.unlock(key(), { ttlMs: 86400001 }), /lifetime/);
    assert.equal(api.isUnlocked(), false);
});

test('notifies consumers on unlock and lock without exposing key bytes', () => {
    const events = [];
    const unsubscribe = api.subscribe((event) => events.push(event));
    api.unlock(key(), { ttlMs: 5000 });
    api.lock('sentry-locked');
    unsubscribe();
    assert.deepEqual(events.map((event) => [event.state, event.reason]), [
        ['unlocked', 'unlock'],
        ['locked', 'sentry-locked']
    ]);
    assert.equal(Object.hasOwn(events[0], 'key'), false);
});

test('replacing an unlocked key invalidates the previous key and expiry', async () => {
    api.unlock(key(), { ttlMs: 1000 });
    const replacement = new Uint8Array(32).fill(9);
    api.unlock(replacement, { ttlMs: 5000 });
    await new Promise((resolve) => setTimeout(resolve, 1050));
    assert.equal(api.isUnlocked(), true);
    assert.equal(api.getMasterKey()[0], 9);
    api.lock('test-cleanup');
});

test('pagehide immediately locks the shared browser key session', () => {
    api.unlock(key(), { ttlMs: 5000 });
    windowStub.dispatch('pagehide');
    assert.equal(api.isUnlocked(), false);
    assert.equal(api.getMasterKey(), null);
});
