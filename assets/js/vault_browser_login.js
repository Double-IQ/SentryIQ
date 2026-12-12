(function (root) {
    'use strict';

    var state = 'locked';
    var snapshot = null;
    var masterKey = null;
    var csrf = '';
    var listeners = new Set();

    function emit(next, detail) {
        state = next;
        var event = Object.freeze({ state: state, detail: detail || null });
        listeners.forEach(function (listener) { try { listener(event); } catch (_) {} });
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

    function b64urlToBytes(value) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Browser auth challenge encoding is invalid.');
        var binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }

    function bytesToB64url(value) {
        var bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        var binary = '';
        for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    async function jsonRequest(url, method, body, token) {
        var response = await root.fetch(url, {
            method: method,
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {
                Accept: 'application/json',
                'Content-Type': 'application/json',
                'X-CSRF-Token': token || csrf
            },
            body: body === null ? undefined : JSON.stringify(body)
        });
        var result;
        try { result = await response.json(); } catch (_) { throw new Error('Browser Vault authentication returned invalid JSON.'); }
        if (!response.ok) {
            var error = new Error(result && result.error ? result.error : 'Browser Vault authentication failed.');
            error.status = response.status;
            throw error;
        }
        return result;
    }

    async function begin() {
        emit('challenge-loading');
        var response = await root.fetch('api/vault-browser-auth.php?action=challenge', {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'application/json' }
        });
        var result;
        try { result = await response.json(); } catch (_) { throw new Error('Browser Vault challenge response is invalid.'); }
        if (!response.ok || !result || result.protocol !== 'SENTRYIQ-BROWSER-AUTH-V1' ||
            !result.envelope || typeof result.challenge !== 'string' || typeof result.csrf_token !== 'string') {
            throw new Error(result && result.error ? result.error : 'Unable to begin browser Vault authentication.');
        }
        snapshot = { envelope: result.envelope, challenge: b64urlToBytes(result.challenge) };
        csrf = result.csrf_token;
        emit('ready');
        return { envelope: snapshot.envelope };
    }

    function deriveArgon2id() {
        if (!root.sodium || !root.SentryIQVaultArgon2id) throw new Error('Pinned browser Argon2id is unavailable.');
        return root.SentryIQVaultArgon2id.createAdapter(root.sodium);
    }

    function getSystemConfig(records) {
        if (!Array.isArray(records)) throw new Error('Vault records did not decrypt to an array.');
        for (var i = 0; i < records.length; i++) {
            if (records[i] && records[i].type === 'system_config') return records[i];
        }
        throw new Error('Vault system configuration is missing.');
    }

    async function completeKeyUnlock(key) {
        if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Vault Master Key is invalid.');
        if (!snapshot) throw new Error('Start browser authentication before unlocking.');
        masterKey = new Uint8Array(key);
        key.fill(0);
        var records = null;
        try {
            records = await root.SentryIQVaultRecordsCrypto.decryptVaultRecords(snapshot.envelope, masterKey);
            var system = getSystemConfig(records);
            var username = String(system.app_username || '').trim();
            var email = String(system['2fa_email'] || '').trim();
            if (!username || username.length > 128 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
                throw new Error('Vault account verification email or username is invalid.');
            }
            var proof = await root.SentryIQVaultBrowserAuth.createChallengeProof(masterKey, snapshot.challenge);
            var result;
            try {
                result = await jsonRequest('api/vault-browser-auth.php', 'POST', {
                    action: 'verify-key',
                    csrf_token: csrf,
                    proof: bytesToB64url(proof),
                    username: username,
                    email: email
                }, csrf);
            } finally { proof.fill(0); }
            if (!result || result.protocol !== 'SENTRYIQ-BROWSER-AUTH-V1' || result.status !== 'pending_2fa') {
                throw new Error('Browser VMK proof was not accepted for second-factor verification.');
            }
            emit('pending-2fa', { username: username, email: email });
            return { username: username, email: email };
        } catch (error) {
            if (masterKey) masterKey.fill(0);
            masterKey = null;
            emit('unlock-failed', error && error.message ? error.message : 'unlock-failed');
            throw error;
        } finally {
            if (Array.isArray(records)) wipePlaintext(records);
        }
    }

    async function unlockWithPassword(password) {
        if (!snapshot) throw new Error('Start browser authentication before unlocking.');
        emit('password-unwrapping');
        var vmk = await root.SentryIQVaultClientKey.unwrapVaultKey(snapshot.envelope, password, deriveArgon2id());
        return completeKeyUnlock(vmk);
    }

    async function unlockWithRecovery(recoveryKey) {
        if (!snapshot) throw new Error('Start browser authentication before unlocking.');
        emit('recovery-unwrapping');
        var vmk = await root.SentryIQVaultClientKey.unwrapRecoveryKey(snapshot.envelope, recoveryKey, deriveArgon2id());
        return completeKeyUnlock(vmk);
    }

    async function unlockWithPasskey(passkeyEnvelope, prfOutput, salt, credentialId) {
        if (!snapshot) throw new Error('Start browser authentication before unlocking.');
        emit('passkey-unwrapping');
        var vmk = await root.SentryIQPasskeyClientKey.unwrapVaultKey(passkeyEnvelope, prfOutput, salt, credentialId);
        return completeKeyUnlock(vmk);
    }

    async function unlockWithRegisteredPasskey() {
        if (!snapshot) throw new Error('Start browser authentication before unlocking.');
        if (!root.PublicKeyCredential || !root.navigator || !root.navigator.credentials) {
            throw new Error('Passkeys are not available in this browser.');
        }
        emit('passkey-authenticating');
        var optionsResponse = await root.fetch('passkey_auth.php?action=login-options', {
            credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' }
        });
        var options;
        try { options = await optionsResponse.json(); } catch (_) { throw new Error('Passkey options response is invalid.'); }
        if (!optionsResponse.ok || !options || options.status !== 'ok' || !options.options) {
            throw new Error(options && options.message ? options.message : 'Unable to start passkey authentication.');
        }
        var publicKey = options.options;
        publicKey.challenge = b64urlToBytes(publicKey.challenge).buffer;
        if (!publicKey.extensions || !publicKey.extensions.prf || !publicKey.extensions.prf.eval) {
            throw new Error('The registered passkey does not support the Vault PRF key unwrap.');
        }
        publicKey.extensions.prf.eval.first = b64urlToBytes(publicKey.extensions.prf.eval.first).buffer;
        var credential = await root.navigator.credentials.get({ publicKey: publicKey });
        if (!credential) throw new Error('Passkey authentication was cancelled.');
        var extensionResults = credential.getClientExtensionResults ? credential.getClientExtensionResults() : {};
        var prfValue = extensionResults && extensionResults.prf && extensionResults.prf.results
            ? extensionResults.prf.results.first : null;
        if (!prfValue) throw new Error('This passkey did not return the required PRF output.');
        var prfOutput = new Uint8Array(prfValue);
        if (prfOutput.length !== 32) { prfOutput.fill(0); throw new Error('Passkey PRF output must be 32 bytes.'); }
        var response = credential.response;
        var assertion = {
            action: 'browser-login',
            csrf_token: csrf,
            rawId: bytesToB64url(credential.rawId),
            clientDataJSON: bytesToB64url(response.clientDataJSON),
            authenticatorData: bytesToB64url(response.authenticatorData),
            signature: bytesToB64url(response.signature)
        };
        var verified;
        try {
            var verifyResponse = await root.fetch('passkey_auth.php', {
                method: 'POST', credentials: 'same-origin', cache: 'no-store',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrf },
                body: JSON.stringify(assertion)
            });
            try { verified = await verifyResponse.json(); } catch (_) { throw new Error('Passkey verification response is invalid.'); }
            if (!verifyResponse.ok || !verified || verified.status !== 'ok' ||
                !verified.wrap || typeof verified.salt !== 'string' || typeof verified.credentialId !== 'string') {
                throw new Error(verified && verified.message ? verified.message : 'Passkey assertion verification failed.');
            }
            var vmk = await root.SentryIQPasskeyClientKey.unwrapVaultKey(
                verified.wrap, prfOutput, verified.salt, verified.credentialId
            );
            return await completeKeyUnlock(vmk);
        } finally {
            prfOutput.fill(0);
        }
    }

    async function verifyCode(code) {
        if (!masterKey || state !== 'pending-2fa') throw new Error('Browser VMK proof must succeed before email verification.');
        if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) throw new TypeError('Enter the six-digit verification code.');
        emit('verifying-2fa');
        var result;
        try {
            result = await jsonRequest('api/vault-browser-auth.php', 'POST', {
                action: 'verify-2fa',
                csrf_token: csrf,
                code: code
            }, csrf);
        } catch (error) {
            if (error && (error.status === 400 || error.status === 429)) {
                if (masterKey) masterKey.fill(0);
                masterKey = null;
                snapshot = null;
                emit('locked', error.message || 'verification-expired');
            } else {
                emit('pending-2fa', error && error.message ? error.message : 'verification-failed');
            }
            throw error;
        }
        if (!result || result.protocol !== 'SENTRYIQ-BROWSER-AUTH-V1' || result.status !== 'authenticated' || typeof result.csrf_token !== 'string') {
            emit('pending-2fa', 'verification-failed');
            throw new Error('Browser Vault second-factor verification failed.');
        }
        csrf = result.csrf_token;
        var csrfMeta = root.document.querySelector('meta[name="csrf-token"]');
        if (csrfMeta) csrfMeta.setAttribute('content', csrf);
        var keyForController = new Uint8Array(masterKey);
        try {
            var records = await root.SentryIQVaultBrowserController.unlock(keyForController);
            emit('unlocked', { count: records.length });
            return records;
        } catch (error) {
            emit('locked', error && error.message ? error.message : 'vault-load-failed');
            throw error;
        } finally {
            masterKey.fill(0);
            masterKey = null;
            keyForController.fill(0);
            snapshot = null;
        }
    }

    async function lock() {
        if (masterKey) masterKey.fill(0);
        masterKey = null;
        snapshot = null;
        if (root.SentryIQVaultBrowserController) root.SentryIQVaultBrowserController.lock('browser-login-lock');
        emit('locking');
        try {
            await jsonRequest('api/vault-browser-auth.php', 'POST', { action: 'lock', csrf_token: csrf }, csrf);
        } finally {
            csrf = '';
            emit('locked');
        }
    }

    function subscribe(listener) {
        if (typeof listener !== 'function') throw new TypeError('A browser login listener is required.');
        listeners.add(listener);
        return function () { listeners.delete(listener); };
    }

    if (root.addEventListener) root.addEventListener('pagehide', function () {
        if (masterKey) masterKey.fill(0);
        masterKey = null;
        snapshot = null;
        csrf = '';
        emit('locked', 'pagehide');
    });

    root.SentryIQVaultBrowserLogin = Object.freeze({
        begin: begin,
        unlockWithPassword: unlockWithPassword,
        unlockWithRecovery: unlockWithRecovery,
        unlockWithPasskey: unlockWithPasskey,
        unlockWithRegisteredPasskey: unlockWithRegisteredPasskey,
        verifyCode: verifyCode,
        lock: lock,
        subscribe: subscribe,
        getState: function () { return state; }
    });
}(typeof window !== 'undefined' ? window : globalThis));
