(function (root) {
    'use strict';

    const KEY_BYTES = 32;
    const DEFAULT_TTL_MS = 15 * 60 * 1000;
    let masterKey = null;
    let expiresAt = 0;
    let expiryTimer = null;
    const listeners = new Set();
    let lockChannel = null;

    function notify(state, reason) {
        const snapshot = Object.freeze({ state: state, reason: reason, expiresAt: expiresAt });
        listeners.forEach(function (listener) {
            try { listener(snapshot); } catch (_) { /* A consumer must not interrupt key cleanup. */ }
        });
    }

    function clearTimer() {
        if (expiryTimer !== null) root.clearTimeout(expiryTimer);
        expiryTimer = null;
    }

    function lock(reason, broadcast) {
        clearTimer();
        if (masterKey !== null) masterKey.fill(0);
        masterKey = null;
        expiresAt = 0;
        const lockReason = typeof reason === 'string' && reason ? reason : 'manual';
        if (lockChannel && broadcast !== false) {
            try { lockChannel.postMessage({ type: 'sentryiq-vault-lock', reason: lockReason }); } catch (_) {}
        }
        notify('locked', lockReason);
    }

    function unlock(key, options) {
        if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) {
            throw new TypeError('Vault Master Key must be a 32-byte Uint8Array.');
        }
        const settings = options || {};
        const ttl = settings.ttlMs === undefined ? DEFAULT_TTL_MS : settings.ttlMs;
        if (!Number.isSafeInteger(ttl) || ttl < 1000 || ttl > 12 * 60 * 60 * 1000) {
            throw new RangeError('Vault key session lifetime is outside the allowed range.');
        }

        clearTimer();
        if (masterKey !== null) masterKey.fill(0);
        masterKey = new Uint8Array(key);
        expiresAt = Date.now() + ttl;
        expiryTimer = root.setTimeout(function () { lock('expired'); }, ttl);
        notify('unlocked', 'unlock');
        return expiresAt;
    }

    function getMasterKey() {
        if (masterKey === null) return null;
        if (Date.now() >= expiresAt) {
            lock('expired');
            return null;
        }
        // Never hand a caller the session's owned buffer.
        return new Uint8Array(masterKey);
    }

    function isUnlocked() {
        if (masterKey === null) return false;
        if (Date.now() >= expiresAt) {
            lock('expired');
            return false;
        }
        return true;
    }

    function subscribe(listener) {
        if (typeof listener !== 'function') throw new TypeError('A key-session listener is required.');
        listeners.add(listener);
        return function unsubscribe() { listeners.delete(listener); };
    }

    // Lock notifications cross same-origin tabs without ever transmitting key bytes.
    if (root && root.document && typeof root.BroadcastChannel === 'function') {
        try {
            lockChannel = new root.BroadcastChannel('sentryiq-vault-key-session-v1');
            lockChannel.onmessage = function (event) {
                if (event && event.data && event.data.type === 'sentryiq-vault-lock') {
                    lock(event.data.reason || 'remote-lock', false);
                }
            };
        } catch (_) { lockChannel = null; }
    }

    // A page entering the back/forward cache must not retain a live in-memory VMK.
    function handlePageHide() { lock('pagehide'); }
    if (root && typeof root.addEventListener === 'function') {
        root.addEventListener('pagehide', handlePageHide);
    }

    root.SentryIQVaultKeySession = Object.freeze({
        unlock: unlock,
        lock: lock,
        getMasterKey: getMasterKey,
        isUnlocked: isUnlocked,
        subscribe: subscribe
    });
}(typeof window !== 'undefined' ? window : globalThis));
