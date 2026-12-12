(function () {
    'use strict';

    var byId = function (id) { return document.getElementById(id); };
    var status = byId('browser-vault-status');
    var unlockSection = byId('browser-vault-unlock');
    var dashboard = byId('browser-vault-dashboard');
    var recordList = byId('browser-vault-record-list');
    var recordForm = byId('browser-vault-record-form');
    var activeRecords = [];
    var allRecords = [];

    function setStatus(message) { status.textContent = message || ''; }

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

    function decodeB64url(value) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Passkey registration data is invalid.');
        var binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    }

    function encodeB64url(buffer) {
        var bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
        var binary = '';
        for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    function cborLength(bytes, offset, additional) {
        if (additional < 24) return { length: additional, offset: offset };
        var count = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : additional === 27 ? 8 : 0;
        if (!count || offset + count > bytes.length) throw new Error('Passkey attestation CBOR length is invalid.');
        var length = 0;
        for (var i = 0; i < count; i++) {
            length = length * 256 + bytes[offset++];
            if (!Number.isSafeInteger(length)) throw new Error('Passkey attestation CBOR is oversized.');
        }
        return { length: length, offset: offset };
    }

    function cborSkip(bytes, offset) {
        if (offset >= bytes.length) throw new Error('Passkey attestation CBOR is truncated.');
        var initial = bytes[offset++];
        var major = initial >> 5;
        var additional = initial & 31;
        var size = cborLength(bytes, offset, additional);
        offset = size.offset;
        if (major === 0 || major === 1) return offset;
        if (major === 2 || major === 3) {
            if (offset + size.length > bytes.length) throw new Error('Passkey attestation CBOR string is truncated.');
            return offset + size.length;
        }
        if (major === 4) {
            for (var i = 0; i < size.length; i++) offset = cborSkip(bytes, offset);
            return offset;
        }
        if (major === 5) {
            for (var j = 0; j < size.length * 2; j++) offset = cborSkip(bytes, offset);
            return offset;
        }
        if (major === 6) return cborSkip(bytes, offset);
        if (major === 7) {
            var extra = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : additional === 27 ? 8 : 0;
            if (offset + extra > bytes.length) throw new Error('Passkey attestation CBOR simple value is truncated.');
            return offset + extra;
        }
        throw new Error('Unsupported passkey attestation CBOR value.');
    }

    function extractAuthenticatorData(attestationObject) {
        var bytes = new Uint8Array(attestationObject);
        if (bytes.length < 40) throw new Error('Passkey attestation object is too small.');
        var offset = 0;
        var initial = bytes[offset++];
        if ((initial >> 5) !== 5) throw new Error('Passkey attestation CBOR root must be a map.');
        var mapSize = cborLength(bytes, offset, initial & 31);
        offset = mapSize.offset;
        for (var i = 0; i < mapSize.length; i++) {
            var keyStart = offset;
            var keyInitial = bytes[offset++];
            if ((keyInitial >> 5) !== 3) throw new Error('Passkey attestation CBOR map key must be text.');
            var keySize = cborLength(bytes, offset, keyInitial & 31);
            offset = keySize.offset;
            if (offset + keySize.length > bytes.length) throw new Error('Passkey attestation CBOR key is truncated.');
            var key = new TextDecoder().decode(bytes.slice(offset, offset + keySize.length));
            offset += keySize.length;
            if (key === 'authData') {
                var valueInitial = bytes[offset++];
                if ((valueInitial >> 5) !== 2) throw new Error('Passkey authenticator data must be a CBOR byte string.');
                var valueSize = cborLength(bytes, offset, valueInitial & 31);
                offset = valueSize.offset;
                if (offset + valueSize.length > bytes.length) throw new Error('Passkey authenticator data is truncated.');
                return bytes.slice(offset, offset + valueSize.length);
            }
            offset = cborSkip(bytes, offset);
        }
        throw new Error('Passkey attestation object did not contain authenticator data.');
    }

    function derToPem(buffer) {
        var bytes = new Uint8Array(buffer);
        var binary = '';
        for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        var base64 = btoa(binary);
        return '-----BEGIN PUBLIC KEY-----\n' + (base64.match(/.{1,64}/g) || []).join('\n') + '\n-----END PUBLIC KEY-----\n';
    }

    function clearRecordForm() {
        ['browser-vault-record-id', 'browser-vault-record-label', 'browser-vault-record-username',
            'browser-vault-record-password', 'browser-vault-record-url', 'browser-vault-record-category',
            'browser-vault-record-folder', 'browser-vault-record-notes'].forEach(function (id) {
            byId(id).value = '';
        });
        byId('browser-vault-record-type').value = 'password';
        byId('browser-vault-record-form-heading').textContent = 'Add Record';
        byId('browser-vault-record-cancel').hidden = true;
    }

    function editRecord(record) {
        byId('browser-vault-record-id').value = record.id || '';
        byId('browser-vault-record-type').value = record.type || 'password';
        byId('browser-vault-record-label').value = record.label || '';
        byId('browser-vault-record-username').value = record.username || '';
        byId('browser-vault-record-password').value = record.password || '';
        byId('browser-vault-record-url').value = record.url || '';
        byId('browser-vault-record-category').value = record.category || '';
        byId('browser-vault-record-folder').value = record.folder || '';
        byId('browser-vault-record-notes').value = record.notes || '';
        byId('browser-vault-record-form-heading').textContent = 'Edit Record';
        byId('browser-vault-record-cancel').hidden = false;
        byId('browser-vault-record-label').focus();
    }

    function updateFilterOptions(selectId, values, defaultLabel) {
        var select = byId(selectId);
        var selected = select.value;
        select.replaceChildren();
        var defaultOption = document.createElement('option');
        defaultOption.value = '';
        defaultOption.textContent = defaultLabel;
        select.appendChild(defaultOption);
        values.forEach(function (value) {
            var option = document.createElement('option');
            option.value = value;
            option.textContent = value;
            select.appendChild(option);
        });
        if (values.includes(selected)) select.value = selected;
    }

    function renderRecordList() {
        var query = byId('browser-vault-record-search').value.trim().toLowerCase();
        var category = byId('browser-vault-record-category-filter').value;
        var folder = byId('browser-vault-record-folder-filter').value;
        activeRecords = allRecords.filter(function (record) {
            if (!record || typeof record !== 'object' || record.type === 'system_config') return false;
            if (category && String(record.category || '') !== category) return false;
            if (folder && String(record.folder || '') !== folder) return false;
            var text = [record.label, record.username, record.url, record.notes, record.category, record.folder]
                .map(function (value) { return String(value || '').toLowerCase(); }).join(' ');
            return !query || text.includes(query);
        });
        recordList.replaceChildren();
        if (activeRecords.length === 0) {
            var empty = document.createElement('p');
            empty.textContent = allRecords.some(function (record) { return record && record.type !== 'system_config'; })
                ? 'No records match these filters.' : 'No Vault records yet. Add your first encrypted record below.';
            recordList.appendChild(empty);
            return;
        }
        activeRecords.forEach(function (record) {
            var card = document.createElement('article');
            card.className = 'vault-browser-record';
            var heading = document.createElement('h4');
            heading.textContent = String(record.label || 'Untitled');
            card.appendChild(heading);
            var detail = document.createElement('p');
            detail.textContent = [record.username || '', record.category || '', record.folder || ''].filter(Boolean).join(' · ');
            card.appendChild(detail);
            var edit = document.createElement('button');
            edit.type = 'button';
            edit.className = 'btn';
            edit.textContent = 'Edit';
            edit.addEventListener('click', function () { editRecord(record); });
            card.appendChild(edit);
            var remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'btn';
            remove.textContent = 'Delete';
            remove.addEventListener('click', async function () {
                if (!window.confirm('Delete this Vault record permanently?')) return;
                try {
                    setStatus('Encrypting and saving record deletion…');
                    await window.SentryIQVaultBrowserController.deleteRecord(String(record.id || ''));
                    renderRecords(window.SentryIQVaultBrowserController.getRecords());
                    clearRecordForm();
                    setStatus('Record deleted and encrypted Vault saved.');
                } catch (error) {
                    setStatus(error && error.message ? error.message : 'Unable to delete record.');
                }
            });
            card.appendChild(remove);
            recordList.appendChild(card);
        });
    }

    function renderRecords(records) {
        allRecords = records.filter(function (record) { return record && typeof record === 'object'; });
        updateFilterOptions('browser-vault-record-category-filter', Array.from(new Set(allRecords.filter(function (record) { return record.type !== 'system_config'; }).map(function (record) { return String(record.category || '').trim(); }).filter(Boolean))).sort(), 'All categories');
        updateFilterOptions('browser-vault-record-folder-filter', Array.from(new Set(allRecords.filter(function (record) { return record.type !== 'system_config'; }).map(function (record) { return String(record.folder || '').trim(); }).filter(Boolean))).sort(), 'All folders');
        renderRecordList();
        var system = allRecords.find(function (record) { return record.type === 'system_config'; });
        if (system) {
            byId('browser-vault-settings-username').value = system.app_username || '';
            byId('browser-vault-settings-email').value = system['2fa_email'] || '';
        }
    }

    async function ensureChallenge() {
        if (window.SentryIQVaultBrowserLogin.getState() !== 'ready') {
            await window.SentryIQVaultBrowserLogin.begin();
        }
    }

    byId('browser-vault-password-form').addEventListener('submit', async function (event) {
        event.preventDefault();
        var password = byId('browser-vault-password').value;
        var button = event.submitter;
        if (button) button.disabled = true;
        try {
            await ensureChallenge();
            var pending = await window.SentryIQVaultBrowserLogin.unlockWithPassword(password);
            byId('browser-vault-2fa-form').hidden = false;
            byId('browser-vault-password-form').hidden = true;
            byId('browser-vault-passkey').hidden = true;
            byId('browser-vault-recovery-toggle').hidden = true;
            setStatus('Vault key verified in this browser. Enter the email verification code to continue.');
            byId('browser-vault-2fa-code').focus();
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Browser Vault unlock failed.');
        } finally {
            byId('browser-vault-password').value = '';
            if (button) button.disabled = false;
        }
    });

    byId('browser-vault-passkey').addEventListener('click', async function () {
        this.disabled = true;
        try {
            await ensureChallenge();
            await window.SentryIQVaultBrowserLogin.unlockWithRegisteredPasskey();
            byId('browser-vault-2fa-form').hidden = false;
            byId('browser-vault-password-form').hidden = true;
            byId('browser-vault-passkey').hidden = true;
            byId('browser-vault-recovery-toggle').hidden = true;
            byId('browser-vault-recovery-form').hidden = true;
            setStatus('Passkey unwrapped the Vault key in this browser. Enter the email verification code to continue.');
            byId('browser-vault-2fa-code').focus();
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Browser passkey unlock failed.');
        } finally {
            this.disabled = false;
        }
    });

    byId('browser-vault-recovery-toggle').addEventListener('click', function () {
        byId('browser-vault-recovery-form').hidden = !byId('browser-vault-recovery-form').hidden;
    });

    byId('browser-vault-recovery-form').addEventListener('submit', async function (event) {
        event.preventDefault();
        var recoveryKey = byId('browser-vault-recovery').value;
        var button = event.submitter;
        if (button) button.disabled = true;
        try {
            await ensureChallenge();
            await window.SentryIQVaultBrowserLogin.unlockWithRecovery(recoveryKey);
            byId('browser-vault-2fa-form').hidden = false;
            byId('browser-vault-password-form').hidden = true;
            byId('browser-vault-recovery-form').hidden = true;
            byId('browser-vault-passkey').hidden = true;
            byId('browser-vault-recovery-toggle').hidden = true;
            setStatus('Recovery key verified in this browser. Enter the email verification code to continue.');
            byId('browser-vault-2fa-code').focus();
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Browser Vault recovery failed.');
        } finally {
            byId('browser-vault-recovery').value = '';
            if (button) button.disabled = false;
        }
    });

    byId('browser-vault-2fa-form').addEventListener('submit', async function (event) {
        event.preventDefault();
        var code = byId('browser-vault-2fa-code').value;
        var button = event.submitter;
        if (button) button.disabled = true;
        try {
            var records = await window.SentryIQVaultBrowserLogin.verifyCode(code);
            unlockSection.hidden = true;
            dashboard.hidden = false;
            renderRecords(records);
            await window.SentryIQEncryptedDocumentsUI.initialize();
            setStatus('Vault unlocked in this browser. Server APIs received ciphertext and a VMK possession proof only.');
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Email verification failed.');
        } finally {
            byId('browser-vault-2fa-code').value = '';
            if (button) button.disabled = false;
        }
    });

    recordForm.addEventListener('submit', async function (event) {
        event.preventDefault();
        var id = byId('browser-vault-record-id').value;
        var record = {
            id: id || Array.from(window.crypto.getRandomValues(new Uint8Array(16))).map(function (byte) { return byte.toString(16).padStart(2, '0'); }).join(''),
            type: byId('browser-vault-record-type').value,
            label: byId('browser-vault-record-label').value.trim(),
            username: byId('browser-vault-record-username').value,
            password: byId('browser-vault-record-password').value,
            url: byId('browser-vault-record-url').value,
            category: byId('browser-vault-record-category').value,
            folder: byId('browser-vault-record-folder').value,
            notes: byId('browser-vault-record-notes').value
        };
        if (!record.label) { setStatus('A record label is required.'); return; }
        var button = event.submitter;
        if (button) button.disabled = true;
        try {
            setStatus('Encrypting record in this browser and saving ciphertext…');
            if (id) await window.SentryIQVaultBrowserController.updateRecord(id, record);
            else await window.SentryIQVaultBrowserController.addRecord(record);
            renderRecords(window.SentryIQVaultBrowserController.getRecords());
            clearRecordForm();
            setStatus('Record saved as encrypted Vault ciphertext.');
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Unable to save Vault record.');
        } finally {
            byId('browser-vault-record-password').value = '';
            byId('browser-vault-record-notes').value = '';
            if (button) button.disabled = false;
        }
    });

    byId('browser-vault-record-cancel').addEventListener('click', clearRecordForm);

    byId('browser-vault-record-search').addEventListener('input', renderRecordList);
    byId('browser-vault-record-category-filter').addEventListener('change', renderRecordList);
    byId('browser-vault-record-folder-filter').addEventListener('change', renderRecordList);

    function generateVaultPassword(length) {
        var alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+';
        var limit = Math.floor(256 / alphabet.length) * alphabet.length;
        var output = '';
        while (output.length < length) {
            // Rejection sampling avoids the modulo bias introduced by byte % alphabet.length.
            var random = window.crypto.getRandomValues(new Uint8Array(Math.max(32, (length - output.length) * 2)));
            try {
                for (var i = 0; i < random.length && output.length < length; i += 1) {
                    if (random[i] < limit) output += alphabet[random[i] % alphabet.length];
                }
            } finally {
                random.fill(0);
            }
        }
        return output;
    }

    byId('browser-vault-generate-password').addEventListener('click', function () {
        byId('browser-vault-record-password').value = generateVaultPassword(24);
    });

    byId('browser-vault-settings-form').addEventListener('submit', async function (event) {
        event.preventDefault();
        var records = window.SentryIQVaultBrowserController.getRecords();
        var system = records.find(function (record) { return record && record.type === 'system_config'; });
        if (!system || typeof system.id !== 'string') { setStatus('Vault system configuration is missing.'); return; }
        var username = byId('browser-vault-settings-username').value.trim();
        var email = byId('browser-vault-settings-email').value.trim();
        if (!username || username.length > 128 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || email.length > 254) {
            setStatus('Enter a valid username and 2FA email address.');
            return;
        }
        var button = event.submitter;
        if (button) button.disabled = true;
        try {
            system.app_username = username;
            system['2fa_email'] = email;
            await window.SentryIQVaultBrowserController.updateRecord(system.id, system);
            renderRecords(window.SentryIQVaultBrowserController.getRecords());
            setStatus('Vault settings saved as encrypted ciphertext.');
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Unable to save Vault settings.');
        } finally { if (button) button.disabled = false; }
    });

    var galleryFrame = byId('browser-vault-gallery-frame');

    function sendVaultKeyToGalleryFrame() {
        if (!galleryFrame || !galleryFrame.contentWindow || galleryFrame.hidden) return;
        var vmk = window.SentryIQVaultKeySession.getMasterKey();
        if (!vmk) return;
        var keyBytes = Array.from(vmk);
        try {
            galleryFrame.contentWindow.postMessage({
                type: 'sentryiq-vault-key-unlock',
                key: keyBytes
            }, window.location.origin);
        } finally {
            keyBytes.fill(0);
            vmk.fill(0);
        }
    }

    byId('browser-vault-register-passkey').addEventListener('click', async function () {
        this.disabled = true;
        var vmk = window.SentryIQVaultKeySession.getMasterKey();
        if (!vmk) {
            setStatus('Unlock the Vault before registering a passkey.');
            this.disabled = false;
            return;
        }
        var prfOutput = null;
        try {
            if (!window.PublicKeyCredential || !navigator.credentials) throw new Error('Passkeys are not available in this browser.');
            setStatus('Preparing passkey registration…');
            var optionsResponse = await fetch('passkey_auth.php?action=browser-register-options', {
                credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' }
            });
            var options = await optionsResponse.json();
            if (!optionsResponse.ok || !options || options.status !== 'ok' || !options.options) {
                throw new Error(options && options.message ? options.message : 'Unable to start browser passkey registration.');
            }
            var publicKey = options.options;
            publicKey.challenge = decodeB64url(publicKey.challenge).buffer;
            publicKey.user.id = decodeB64url(publicKey.user.id).buffer;
            if (!publicKey.extensions || !publicKey.extensions.prf || !publicKey.extensions.prf.eval) {
                throw new Error('Passkey PRF extension is required to wrap the Vault key.');
            }
            var salt = decodeB64url(publicKey.extensions.prf.eval.first);
            publicKey.extensions.prf.eval.first = salt.buffer;
            var credential = await navigator.credentials.create({ publicKey: publicKey });
            if (!credential) throw new Error('Passkey registration was cancelled.');
            var response = credential.response;
            var extensionResults = credential.getClientExtensionResults ? credential.getClientExtensionResults() : {};
            var prfValue = extensionResults && extensionResults.prf && extensionResults.prf.results
                ? extensionResults.prf.results.first : null;
            if (!prfValue) throw new Error('This authenticator did not return passkey PRF output.');
            prfOutput = new Uint8Array(prfValue);
            if (prfOutput.length !== 32 || !response.getPublicKey) throw new Error('Passkey PRF or public-key response is invalid.');
            var publicKeyPem = derToPem(response.getPublicKey());
            var credentialId = encodeB64url(credential.rawId);
            var wrap = await window.SentryIQPasskeyClientKey.wrapVaultKey(vmk, prfOutput, salt, credentialId);
            var registration = {
                action: 'browser-register',
                csrf_token: document.querySelector('meta[name="csrf-token"]').content,
                rawId: credentialId,
                clientDataJSON: encodeB64url(response.clientDataJSON),
                authenticatorData: encodeB64url(response.getAuthenticatorData ? response.getAuthenticatorData() : extractAuthenticatorData(response.attestationObject)),
                publicKey: encodeB64url(new TextEncoder().encode(publicKeyPem)),
                wrap: wrap
            };
            var registerResponse = await fetch('passkey_auth.php', {
                method: 'POST', credentials: 'same-origin', cache: 'no-store',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                body: JSON.stringify(registration)
            });
            var result = await registerResponse.json();
            if (!registerResponse.ok || !result || result.status !== 'ok') {
                throw new Error(result && result.message ? result.message : 'Passkey registration failed.');
            }
            setStatus('Passkey registered. Its PRF output and Vault key wrapper were handled in this browser; PHP stored only the encrypted wrapper.');
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Passkey registration failed.');
        } finally {
            if (prfOutput) prfOutput.fill(0);
            vmk.fill(0);
            this.disabled = false;
        }
    });

    byId('browser-vault-open-gallery').addEventListener('click', function () {
        galleryFrame.hidden = !galleryFrame.hidden;
        if (galleryFrame.hidden) return;
        if (!galleryFrame.src || galleryFrame.src === 'about:blank') {
            galleryFrame.addEventListener('load', sendVaultKeyToGalleryFrame, { once: true });
            galleryFrame.src = 'gallery.php?embedded=1';
        } else {
            sendVaultKeyToGalleryFrame();
        }
        this.textContent = galleryFrame.hidden ? 'Open Secure Gallery' : 'Hide Secure Gallery';
    });

    byId('browser-vault-lock').addEventListener('click', async function () {
        this.disabled = true;
        try {
            await window.SentryIQVaultBrowserLogin.lock();
            activeRecords = [];
            allRecords = [];
            recordList.replaceChildren();
            dashboard.hidden = true;
            unlockSection.hidden = false;
            byId('browser-vault-password-form').hidden = false;
            byId('browser-vault-passkey').hidden = false;
            byId('browser-vault-recovery-toggle').hidden = false;
            byId('browser-vault-2fa-form').hidden = true;
            byId('browser-vault-recovery-form').hidden = true;
            clearRecordForm();
            setStatus('Vault locked. Browser key and visible record data cleared.');
        } catch (error) {
            setStatus(error && error.message ? error.message : 'Vault locked locally; server session sign-out failed.');
        } finally {
            this.disabled = false;
        }
    });

    window.SentryIQVaultBrowserLogin.subscribe(function (session) {
        if (session.state === 'locked' && dashboard.hidden && !unlockSection.hidden) {
            byId('browser-vault-password-form').hidden = false;
            byId('browser-vault-passkey').hidden = false;
            byId('browser-vault-recovery-toggle').hidden = false;
            byId('browser-vault-recovery-form').hidden = true;
            byId('browser-vault-2fa-form').hidden = true;
            setStatus(session.detail || 'Unlock again to continue.');
        }
    });

    window.SentryIQVaultKeySession.subscribe(function (session) {
        if (session.state === 'unlocked') {
            sendVaultKeyToGalleryFrame();
        }
        if (session.state === 'locked') {
            wipePlaintext(activeRecords);
            wipePlaintext(allRecords);
            activeRecords = [];
            allRecords = [];
            // A hidden iframe remains live and may still hold Gallery private
            // keys. Always propagate the Vault lock, regardless of visibility.
            if (galleryFrame && galleryFrame.contentWindow) {
                galleryFrame.contentWindow.postMessage({ type: 'sentryiq-vault-key-lock' }, window.location.origin);
            }
            activeRecords = [];
            recordList.replaceChildren();
            clearRecordForm();
            byId('browser-vault-settings-username').value = '';
            byId('browser-vault-settings-email').value = '';
            byId('browser-vault-record-search').value = '';
            byId('browser-vault-record-category-filter').value = '';
            byId('browser-vault-record-folder-filter').value = '';
            if (!dashboard.hidden) {
                dashboard.hidden = true;
                unlockSection.hidden = false;
                byId('browser-vault-password-form').hidden = false;
                byId('browser-vault-passkey').hidden = false;
                byId('browser-vault-2fa-form').hidden = true;
                byId('browser-vault-recovery-toggle').hidden = false;
                byId('browser-vault-recovery-form').hidden = true;
                setStatus('Vault key session locked. Unlock again to continue.');
            }
        }
    });

    window.addEventListener('pagehide', function () {
        ['browser-vault-password', 'browser-vault-recovery', 'browser-vault-2fa-code',
            'browser-vault-record-password', 'browser-vault-record-notes',
            'browser-vault-settings-username', 'browser-vault-settings-email', 'browser-vault-record-search'].forEach(function (id) {
            byId(id).value = '';
        });
        wipePlaintext(activeRecords);
        wipePlaintext(allRecords);
        activeRecords = [];
        allRecords = [];
        recordList.replaceChildren();
    });
}());
