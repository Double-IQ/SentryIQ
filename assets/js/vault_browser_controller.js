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

    function wipePlaintext(value, seen) {
        if (!value || typeof value !== 'object') return;
        var visited = seen || new WeakSet();
        if (visited.has(value)) return;
        visited.add(value);
        if (value instanceof Uint8Array) { value.fill(0); return; }
        Object.keys(value).forEach(function (key) {
            if (typeof value[key] === 'string') value[key] = '';
            else if (value[key] && typeof value[key] === 'object') wipePlaintext(value[key], visited);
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
        if (Array.isArray(records)) wipePlaintext(records);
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
            // A lock can occur while the network fetch or decryption is pending.
            // Never let a late unlock completion repopulate plaintext after lock.
            if (!root.SentryIQVaultKeySession.isUnlocked()) {
                wipePlaintext(snapshot.records);
                throw new Error('Vault locked while loading. Unlock again to continue.');
            }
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

    function cloneRecords(value) {
        if (!Array.isArray(value)) throw new TypeError('Vault records must be an array.');
        return JSON.parse(JSON.stringify(value));
    }

    function getRecords() {
        if (!root.SentryIQVaultKeySession.isUnlocked() || !Array.isArray(records)) {
            throw new Error('Vault is locked.');
        }
        return cloneRecords(records);
    }

    async function saveRecords(nextRecords) {
        requireDependencies();
        if (!root.SentryIQVaultKeySession.isUnlocked() || !Array.isArray(records) || !Array.isArray(nextRecords)) {
            throw new Error('Vault is locked or the replacement record set is invalid.');
        }
        if (busy) throw new Error('A Vault operation is already in progress.');
        busy = true;
        emit('saving');
        var safeRecords;
        try { safeRecords = cloneRecords(nextRecords); }
        catch (error) { busy = false; throw error; }
        var key = root.SentryIQVaultKeySession.getMasterKey();
        if (!key) { busy = false; throw new Error('Vault is locked.'); }
        try {
            var replacement = await root.SentryIQVaultRecordsCrypto.encryptVaultRecords(safeRecords, key, envelope);
            if (!root.SentryIQVaultKeySession.isUnlocked()) throw new Error('Vault locked during save.');
            var result = await request('PUT', { revision: revision, envelope: replacement }, csrfToken());
            // The server may finish a ciphertext write after a local lock. Do not
            // restore decrypted records or controller state into the locked UI.
            if (!root.SentryIQVaultKeySession.isUnlocked()) throw new Error('Vault locked during save.');
            envelope = replacement;
            revision = result.revision;
            wipePlaintext(records);
            records = safeRecords;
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
            if (records !== safeRecords) wipePlaintext(safeRecords);
            busy = false;
        }
    }

    async function addRecord(record) {
        if (!record || typeof record !== 'object' || Array.isArray(record) || typeof record.id !== 'string' || record.id.length < 1 || record.id.length > 128) {
            throw new TypeError('A Vault record with a bounded unique ID is required.');
        }
        var next = getRecords();
        if (next.some(function (item) { return item && item.id === record.id; })) throw new Error('Vault record ID already exists.');
        next.push(cloneRecords([record])[0]);
        return saveRecords(next);
    }

    async function updateRecord(id, replacement) {
        if (typeof id !== 'string' || id.length < 1 || id.length > 128 || !replacement || typeof replacement !== 'object' || Array.isArray(replacement) || replacement.id !== id) {
            throw new TypeError('A matching Vault record ID and replacement are required.');
        }
        var next = getRecords();
        var index = next.findIndex(function (item) { return item && item.id === id; });
        if (index < 0) throw new Error('Vault record was not found.');
        next[index] = cloneRecords([replacement])[0];
        return saveRecords(next);
    }

    async function deleteRecord(id) {
        if (typeof id !== 'string' || id.length < 1 || id.length > 128) throw new TypeError('A bounded Vault record ID is required.');
        var next = getRecords();
        var filtered = next.filter(function (item) { return !item || item.id !== id; });
        if (filtered.length === next.length) throw new Error('Vault record was not found.');
        return saveRecords(filtered);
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
        addRecord: addRecord,
        updateRecord: updateRecord,
        deleteRecord: deleteRecord,
        subscribe: subscribe,
        isBusy: function () { return busy; }
    });
}(typeof window !== 'undefined' ? window : globalThis));
