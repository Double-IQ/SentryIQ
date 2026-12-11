(function (root) {
    'use strict';

    var PROTOCOL = 'SENTRYIQ-VAULT-CIPHERTEXT-V1';
    var API_URL = 'api/vault-envelope.php';
    var listeners = new Set();
    var records = null;
    var envelope = null;
    var revision = null;
    var busy = false;

    function emit(state, detail) {
        var snapshot = Object.freeze({ state: state, detail: detail || null });
        listeners.forEach(function (listener) {
            try { listener(snapshot); } catch (_) { /* UI listeners cannot interrupt crypto cleanup. */ }
        });
    }

    function requireDependencies() {
        if (!root.SentryIQVaultKeySession || !root.SentryIQVaultRecordsCrypto) {
            throw new Error('Browser Vault key session and record crypto must be loaded first.');
        }
    }

    function csrfToken() {
        var meta = root.document && root.document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') || '' : '';
    }

    async function request(method, body, csrf) {
        var headers = { 'Accept': 'application/json' };
        if (body !== null) headers['Content-Type'] = 'application/json';
        if (csrf) headers['X-CSRF-Token'] = csrf;
        var response = await root.fetch(API_URL, {
            method: method,
            credentials: 'same-origin',
            cache: 'no-store',
            headers: headers,
            body: body === null ? undefined : JSON.stringify(body)
        });
        var payload;
        try { payload = await response.json(); } catch (_) { throw new Error('Vault transport returned invalid JSON.'); }
        if (!response.ok) {
            var error = new Error(payload && payload.error ? payload.error : 'Vault transport failed.');
            error.status = response.status;
            throw error;
        }
        if (!payload || payload.protocol !== PROTOCOL) throw new Error('Unsupported Vault transport protocol.');
        return payload;
    }

    async function loadSnapshot() {
        var snapshot = await request('GET', null, '');
        if (!snapshot.envelope || typeof snapshot.revision !== 'string' || snapshot.revision.length !== 64 ||
            typeof snapshot.csrf_token !== 'string' || snapshot.csrf_token.length < 16) {
            throw new Error('Vault snapshot response is malformed.');
        }
        var key = root.SentryIQVaultKeySession.getMasterKey();
        if (!key) throw new Error('Vault is locked.');
        try {
            var decrypted = await root.SentryIQVaultRecordsCrypto.decryptVaultRecords(snapshot.envelope, key);
            return { records: decrypted, envelope: snapshot.envelope, revision: snapshot.revision, csrf: snapshot.csrf_token };
        } finally {
            key.fill(0);
        }
    }

    function clearPlaintext(reason) {
        if (Array.isArray(records)) {
            records.forEach(function (record) {
                if (record && typeof record === 'object') {
                    Object.keys(record).forEach(function (key) {
                        if (typeof record[key] === 'string') record[key] = '';
                    });
                }
            });
        }
        records = null;
        envelope = null;
        revision = null;
        emit('locked', reason);
    }

    async function unlock(masterKey) {
        requireDependencies();
        root.SentryIQVaultKeySession.unlock(masterKey);
        if (masterKey instanceof Uint8Array) masterKey.fill(0);
        busy = true;
        emit('loading');
        try {
            var snapshot = await loadSnapshot();
            records = snapshot.records;
            envelope = snapshot.envelope;
            revision = snapshot.revision;
            emit('unlocked', { count: records.length });
            return records.map(function (record) { return Object.assign({}, record); });
        } catch (error) {
            root.SentryIQVaultKeySession.lock('browser-controller-unlock-failed');
            clearPlaintext('unlock-failed');
            throw error;
        } finally {
            busy = false;
        }
    }

    function getRecords() {
        if (!root.SentryIQVaultKeySession.isUnlocked() || !Array.isArray(records)) {
            throw new Error('Vault is locked.');
        }
        return records.map(function (record) { return Object.assign({}, record); });
    }

    async function saveRecords(nextRecords) {
        requireDependencies();
        if (!root.SentryIQVaultKeySession.isUnlocked() || !Array.isArray(records) || !Array.isArray(nextRecords)) {
            throw new Error('Vault is locked or the replacement record set is invalid.');
        }
        if (busy) throw new Error('A Vault operation is already in progress.');
        busy = true;
        emit('saving');
        var key = root.SentryIQVaultKeySession.getMasterKey();
        if (!key) { busy = false; throw new Error('Vault is locked.'); }
        try {
            var replacement = await root.SentryIQVaultRecordsCrypto.encryptVaultRecords(nextRecords, key, envelope);
            var result = await request('PUT', { revision: revision, envelope: replacement }, csrfToken());
            envelope = replacement;
            revision = result.revision;
            records = nextRecords.map(function (record) { return Object.assign({}, record); });
            emit('saved', { count: records.length, revision: revision });
            return getRecords();
        } catch (error) {
            if (error && error.status === 409) {
                emit('conflict', 'The Vault changed in another tab or session. Reload before editing again.');
            } else {
                emit('save-failed', error && error.message ? error.message : 'save-failed');
            }
            throw error;
        } finally {
            key.fill(0);
            busy = false;
        }
    }

    function lock(reason) {
        root.SentryIQVaultKeySession.lock(reason || 'browser-controller-lock');
        clearPlaintext(reason || 'manual');
    }

    function subscribe(listener) {
        if (typeof listener !== 'function') throw new TypeError('A Vault controller listener is required.');
        listeners.add(listener);
        return function () { listeners.delete(listener); };
    }

    requireDependencies();
    root.SentryIQVaultKeySession.subscribe(function (state) {
        if (state.state === 'locked') clearPlaintext(state.reason);
    });

    root.SentryIQVaultBrowserController = Object.freeze({
        unlock: unlock,
        lock: lock,
        getRecords: getRecords,
        saveRecords: saveRecords,
        subscribe: subscribe,
        isBusy: function () { return busy; }
    });
}(typeof window !== 'undefined' ? window : globalThis));
