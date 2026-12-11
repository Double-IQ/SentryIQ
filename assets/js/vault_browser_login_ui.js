(function () {
    'use strict';

    var byId = function (id) { return document.getElementById(id); };
    var status = byId('browser-vault-status');
    var unlockSection = byId('browser-vault-unlock');
    var dashboard = byId('browser-vault-dashboard');
    var recordList = byId('browser-vault-record-list');
    var recordForm = byId('browser-vault-record-form');
    var activeRecords = [];

    function setStatus(message) { status.textContent = message || ''; }

    function clearRecordForm() {
        ['browser-vault-record-id', 'browser-vault-record-label', 'browser-vault-record-username',
            'browser-vault-record-password', 'browser-vault-record-url', 'browser-vault-record-category',
            'browser-vault-record-folder', 'browser-vault-record-notes'].forEach(function (id) {
            byId(id).value = '';
        });
        byId('browser-vault-record-form-heading').textContent = 'Add Record';
        byId('browser-vault-record-cancel').hidden = true;
    }

    function editRecord(record) {
        byId('browser-vault-record-id').value = record.id || '';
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

    function renderRecords(records) {
        activeRecords = records.filter(function (record) {
            return record && typeof record === 'object' && record.type !== 'system_config';
        });
        recordList.replaceChildren();
        if (activeRecords.length === 0) {
            var empty = document.createElement('p');
            empty.textContent = 'No Vault records yet. Add your first encrypted record below.';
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
            type: 'password',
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

    var galleryFrame = byId('browser-vault-gallery-frame');

    function sendVaultKeyToGalleryFrame() {
        if (!galleryFrame || !galleryFrame.contentWindow || galleryFrame.hidden) return;
        var vmk = window.SentryIQVaultKeySession.getMasterKey();
        if (!vmk) return;
        try {
            galleryFrame.contentWindow.postMessage({
                type: 'sentryiq-vault-key-unlock',
                key: Array.from(vmk)
            }, window.location.origin);
        } finally { vmk.fill(0); }
    }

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

    window.SentryIQVaultKeySession.subscribe(function (session) {
        if (session.state === 'unlocked') {
            sendVaultKeyToGalleryFrame();
        }
        if (session.state === 'locked') {
            if (galleryFrame && galleryFrame.contentWindow && !galleryFrame.hidden) {
                galleryFrame.contentWindow.postMessage({ type: 'sentryiq-vault-key-lock' }, window.location.origin);
            }
            activeRecords = [];
            recordList.replaceChildren();
            clearRecordForm();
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
            'browser-vault-record-password', 'browser-vault-record-notes'].forEach(function (id) {
            byId(id).value = '';
        });
        activeRecords = [];
        recordList.replaceChildren();
    });
}());
