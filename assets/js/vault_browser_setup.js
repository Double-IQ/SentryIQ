(function (root) {
    'use strict';

    var page = root.document && root.document.getElementById('browser-vault-setup');
    if (!page) return;

    var form = root.document.getElementById('browser-vault-setup-form');
    var passwordInput = root.document.getElementById('setup-master-password');
    var confirmInput = root.document.getElementById('setup-master-password-confirm');
    var recoveryPanel = root.document.getElementById('setup-recovery-panel');
    var recoveryOutput = root.document.getElementById('setup-recovery-key');
    var recoverySaved = root.document.getElementById('setup-recovery-saved');
    var copyButton = root.document.getElementById('setup-copy-recovery');
    var finishButton = root.document.getElementById('setup-finish');
    var status = root.document.getElementById('setup-status');
    var prepareButton = root.document.getElementById('setup-prepare');
    var pending = null;
    var busy = false;

    function setStatus(message, isError) {
        status.textContent = message;
        status.dataset.state = isError ? 'error' : 'ok';
    }

    function encodeBase64(bytes) {
        var binary = '';
        for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary);
    }

    function makeRecoveryKey() {
        var bytes = root.crypto.getRandomValues(new Uint8Array(32));
        var hex = Array.from(bytes).map(function (value) { return value.toString(16).padStart(2, '0'); }).join('').toUpperCase();
        bytes.fill(0);
        return hex;
    }

    function formatRecoveryKey(value) {
        return value.match(/.{1,8}/g).join('-');
    }

    function clearPending() {
        if (!pending) return;
        if (pending.vmk instanceof Uint8Array) pending.vmk.fill(0);
        if (pending.verifier instanceof Uint8Array) pending.verifier.fill(0);
        pending.recoveryKey = '';
        pending.envelope = null;
        pending = null;
    }

    async function prepareVault(event) {
        event.preventDefault();
        if (busy || pending) return;
        var password = passwordInput.value;
        var confirmation = confirmInput.value;
        if (password.length < 12 || password.length > 4096) {
            setStatus('Use a master password of at least 12 characters.', true);
            return;
        }
        if (password !== confirmation) {
            setStatus('The master password entries do not match.', true);
            return;
        }
        if (!root.crypto || !root.crypto.subtle || typeof root.crypto.getRandomValues !== 'function' ||
            !root.SentryIQVaultArgon2id || !root.SentryIQVaultClientKey ||
            !root.SentryIQVaultRecordsCrypto || !root.SentryIQVaultBrowserAuth) {
            setStatus('Browser cryptography is unavailable. Use a current HTTPS browser.', true);
            return;
        }

        busy = true;
        prepareButton.disabled = true;
        setStatus('Creating your encrypted Vault locally in this browser…', false);
        var vmk = root.crypto.getRandomValues(new Uint8Array(32));
        var recoveryKey = makeRecoveryKey();
        try {
            var derive = root.SentryIQVaultArgon2id.createAdapter(root.sodium);
            var passwordWrap = await root.SentryIQVaultClientKey.wrapVaultKey(vmk, password, derive);
            var recoveryWrap = await root.SentryIQVaultClientKey.wrapRecoveryKey(vmk, recoveryKey, derive);
            var username = page.getAttribute('data-username') || '';
            var email = page.getAttribute('data-email') || '';
            var records = [{
                id: 'sys_config_node',
                type: 'system_config',
                app_username: username,
                '2fa_email': email,
                documents_root_salt: '',
                documents_root_key_id: '',
                imap_password: '',
                categories: [],
                folders: {}
            }];
            var envelope = await root.SentryIQVaultRecordsCrypto.encryptInitialVaultRecords(
                records, vmk, passwordWrap.kdf, passwordWrap.key_wrap, recoveryWrap
            );
            var verifier = await root.SentryIQVaultBrowserAuth.deriveVerifier(vmk);
            pending = { vmk: vmk, verifier: verifier, envelope: envelope, recoveryKey: recoveryKey };
            vmk = null;
            recoveryKey = '';
            passwordInput.value = '';
            confirmInput.value = '';
            form.hidden = true;
            recoveryOutput.textContent = formatRecoveryKey(pending.recoveryKey);
            recoveryPanel.hidden = false;
            setStatus('Vault keys and encrypted records are ready. Save your recovery key before finishing.', false);
        } catch (error) {
            if (vmk instanceof Uint8Array) vmk.fill(0);
            recoveryKey = '';
            prepareButton.disabled = false;
            setStatus(error && error.message ? error.message : 'Browser Vault setup failed.', true);
        } finally {
            busy = false;
        }
    }

    async function finishSetup() {
        if (busy || !pending || !recoverySaved.checked) return;
        busy = true;
        finishButton.disabled = true;
        setStatus('Saving only encrypted Vault data and the browser authentication verifier…', false);
        try {
            var meta = root.document.querySelector('meta[name="csrf-token"]');
            var csrf = meta ? meta.getAttribute('content') || '' : '';
            var response = await root.fetch('api/vault-initialize.php', {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: {
                    'Accept': 'application/json',
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': csrf
                },
                body: JSON.stringify({
                    envelope: pending.envelope,
                    verifier: encodeBase64(pending.verifier)
                })
            });
            var result = await response.json();
            if (!response.ok || !result || result.status !== 'ok') {
                throw new Error(result && result.message ? result.message : 'The encrypted Vault could not be saved.');
            }
            clearPending();
            recoveryOutput.textContent = '';
            setStatus('Secure setup is complete. Opening browser-only Vault unlock…', false);
            root.location.assign(result.redirect || 'vault_browser_login.php');
        } catch (error) {
            finishButton.disabled = false;
            setStatus(error && error.message ? error.message : 'Secure setup failed. Your recovery key is still visible; retry when ready.', true);
        } finally {
            busy = false;
        }
    }

    form.addEventListener('submit', prepareVault);
    recoverySaved.addEventListener('change', function () {
        finishButton.disabled = !recoverySaved.checked || !pending;
    });
    finishButton.addEventListener('click', finishSetup);
    copyButton.addEventListener('click', async function () {
        if (!pending) return;
        try {
            await root.navigator.clipboard.writeText(formatRecoveryKey(pending.recoveryKey));
            setStatus('Recovery key copied. Store it somewhere secure.', false);
        } catch (_) {
            setStatus('Copy was unavailable. Select and copy the displayed recovery key manually.', true);
        }
    });
    root.addEventListener('pagehide', clearPending);
}(typeof window !== 'undefined' ? window : globalThis));
