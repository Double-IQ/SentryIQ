(function () {
    'use strict';

    var listNode = document.getElementById('browser-vault-document-list');
    var legacyListNode = document.getElementById('browser-vault-legacy-document-list');
    var fileInput = document.getElementById('browser-vault-document-file');
    var uploadForm = document.getElementById('browser-vault-document-upload');
    var documents = [];
    var legacyDocuments = [];
    var loading = false;

    function bytesToB64url(bytes) {
        var binary = '';
        for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    function b64urlToBytes(value) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Documents root salt encoding is invalid.');
        var binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
        var output = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) output[i] = binary.charCodeAt(i);
        if (bytesToB64url(output) !== value) throw new Error('Documents root salt is not canonical.');
        return output;
    }

    function randomId() {
        return Array.from(window.crypto.getRandomValues(new Uint8Array(16)))
            .map(function (byte) { return byte.toString(16).padStart(2, '0'); }).join('');
    }

    async function documentsRootKey() {
        var records = window.SentryIQVaultBrowserController.getRecords();
        var system = records.find(function (record) { return record && record.type === 'system_config'; });
        if (!system || typeof system.id !== 'string') throw new Error('Encrypted Documents need the Vault system configuration record.');
        var saltEncoded = String(system.documents_root_salt || '');
        var rootKeyId = String(system.documents_root_key_id || '');
        if (!saltEncoded || !rootKeyId) {
            var salt = window.crypto.getRandomValues(new Uint8Array(32));
            saltEncoded = bytesToB64url(salt);
            rootKeyId = bytesToB64url(window.crypto.getRandomValues(new Uint8Array(16)));
            system.documents_root_salt = saltEncoded;
            system.documents_root_key_id = rootKeyId;
            await window.SentryIQVaultBrowserController.updateRecord(system.id, system);
            salt.fill(0);
        }
        var rootSalt = b64urlToBytes(saltEncoded);
        if (rootSalt.length !== 32 || !/^[A-Za-z0-9_-]{8,64}$/.test(rootKeyId)) {
            rootSalt.fill(0);
            throw new Error('Encrypted Documents root-key metadata is invalid.');
        }
        var vmk = window.SentryIQVaultKeySession.getMasterKey();
        if (!vmk) { rootSalt.fill(0); throw new Error('Vault is locked.'); }
        try {
            return await window.SentryIQDocumentsCrypto.deriveRootKeyFromVaultVmk(vmk, rootSalt, rootKeyId);
        } finally {
            vmk.fill(0);
            rootSalt.fill(0);
        }
    }

    function setMessage(message) {
        var node = document.createElement('p');
        node.textContent = message;
        listNode.replaceChildren(node);
    }

    function render() {
        listNode.replaceChildren();
        if (documents.length === 0) {
            setMessage('No encrypted Documents found.');
            return;
        }
        documents.forEach(function (item) {
            var row = document.createElement('article');
            row.className = 'vault-browser-document';
            var title = document.createElement('h4');
            title.textContent = item.filename || 'Encrypted document';
            row.appendChild(title);
            var detail = document.createElement('p');
            detail.textContent = (item.size || 0) + ' bytes · ' + new Date(item.createdAt || 0).toLocaleString();
            row.appendChild(detail);
            var download = document.createElement('button');
            download.type = 'button';
            download.className = 'btn';
            download.textContent = 'Decrypt & Download';
            download.addEventListener('click', function () { downloadDocument(item); });
            row.appendChild(download);
            var remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'btn';
            remove.textContent = 'Delete';
            remove.addEventListener('click', function () { deleteDocument(item); });
            row.appendChild(remove);
            listNode.appendChild(row);
        });
    }

    async function initialize() {
        if (loading) return;
        loading = true;
        setMessage('Loading encrypted document metadata in this browser…');
        try {
            var entries = await window.SentryIQEncryptedDocumentsClient.list();
            var metadataEntries = entries.filter(function (entry) { return entry.envelope.role === 'metadata'; });
            var contentById = new Map(entries.filter(function (entry) { return entry.envelope.role === 'content'; }).map(function (entry) { return [entry.id, entry]; }));
            var rootKey = await documentsRootKey();
            var recovered = [];
            try {
                for (var i = 0; i < metadataEntries.length; i++) {
                    var entry = metadataEntries[i];
                    var plaintext = await window.SentryIQEncryptedDocumentsClient.downloadMetadata(entry.id, rootKey);
                    var serialized = '';
                    try {
                        serialized = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(plaintext));
                        var metadata = JSON.parse(serialized);
                        var contentId = metadata && metadata.contentObjectId;
                        if (!metadata || typeof contentId !== 'string' || !contentById.has(contentId) ||
                            typeof metadata.filename !== 'string' || metadata.filename.length > 1024) continue;
                        recovered.push({
                            metadataId: entry.id,
                            contentId: contentId,
                            filename: metadata.filename,
                            mimeType: typeof metadata.mimeType === 'string' && metadata.mimeType.length <= 256 ? metadata.mimeType : 'application/octet-stream',
                            size: Number(metadata.size) || contentById.get(contentId).size,
                            createdAt: Number(metadata.createdAt) || entry.created_at,
                            contentEnvelope: contentById.get(contentId).envelope,
                            legacySourceId: typeof metadata.legacySourceId === 'string' ? metadata.legacySourceId : ''
                        });
                    } finally {
                        new Uint8Array(plaintext).fill(0);
                        serialized = '';
                    }
                }
            } finally { rootKey.fill(0); }
            documents = recovered;
            render();
            await loadLegacyDocuments();
        } catch (error) {
            documents = [];
            legacyDocuments = [];
            renderLegacyDocuments();
            setMessage(error && error.message ? error.message : 'Unable to load encrypted Documents.');
        } finally { loading = false; }
    }

    function renderLegacyDocuments() {
        legacyListNode.replaceChildren();
        if (legacyDocuments.length === 0) {
            var empty = document.createElement('p');
            empty.textContent = 'No legacy plaintext Documents remain to migrate.';
            legacyListNode.appendChild(empty);
            return;
        }
        legacyDocuments.forEach(function (item) {
            var row = document.createElement('article');
            row.className = 'vault-browser-document';
            var title = document.createElement('h4');
            title.textContent = item.name || 'Legacy document';
            row.appendChild(title);
            var detail = document.createElement('p');
            detail.textContent = (item.size || 0) + ' bytes · ' + new Date(item.created_at || 0).toLocaleString() + ' · Legacy server copy';
            row.appendChild(detail);
            var migrate = document.createElement('button');
            migrate.type = 'button';
            migrate.className = 'btn btn-primary';
            migrate.textContent = 'Encrypt & Migrate';
            migrate.addEventListener('click', function () { migrateLegacyDocument(item); });
            row.appendChild(migrate);
            legacyListNode.appendChild(row);
        });
    }

    async function loadLegacyDocuments() {
        var response = await window.fetch('api/documents-legacy.php?action=list', {
            credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' }
        });
        var payload;
        try { payload = await response.json(); } catch (_) { throw new Error('Legacy Documents index is invalid.'); }
        if (!response.ok || !payload || payload.protocol !== 'SENTRYIQ-LEGACY-DOCUMENTS-V1' || !Array.isArray(payload.documents)) {
            throw new Error(payload && payload.error ? payload.error : 'Unable to list legacy Documents.');
        }
        legacyDocuments = payload.documents.filter(function (item) {
            return item && /^[a-f0-9]{32}$/.test(item.id) && typeof item.name === 'string';
        });
        renderLegacyDocuments();
    }

    async function migrateLegacyDocument(item) {
        if (documents.some(function (document) { return document.legacySourceId === item.id; })) {
            try {
                await window.fetch('api/documents-legacy.php', {
                    method: 'POST', credentials: 'same-origin', cache: 'no-store',
                    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]').content },
                    body: JSON.stringify({ action: 'delete', id: item.id, csrf_token: document.querySelector('meta[name="csrf-token"]').content })
                }).then(async function (response) {
                    var result = await response.json();
                    if (!response.ok || !result || result.deleted !== true) throw new Error(result.error || 'Legacy copy deletion failed.');
                });
                await initialize();
                setMessage('The encrypted migration already exists; the legacy plaintext copy has now been removed.');
            } catch (error) { setMessage(error && error.message ? error.message : 'Unable to remove legacy copy.'); }
            return;
        }
        setMessage('Downloading legacy file into this browser for immediate encryption…');
        var rootKey = null;
        var plaintext = null;
        var encryptedMetadata = null;
        var contentId = randomId();
        var metadataId = randomId();
        var contentCreated = false;
        var metadataCreated = false;
        try {
            var response = await window.fetch('api/documents-legacy.php?id=' + encodeURIComponent(item.id), {
                credentials: 'same-origin', cache: 'no-store'
            });
            if (!response.ok) throw new Error('Legacy document download failed (' + response.status + ').');
            var header = response.headers.get('X-SentryIQ-Legacy-Document-Metadata');
            if (!header || header.length > 8192) throw new Error('Legacy document metadata header is missing or oversized.');
            var decoded = b64urlToBytes(header);
            var metadata;
            try { metadata = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decoded)); }
            catch (_) { throw new Error('Legacy document metadata is invalid.'); }
            plaintext = new Uint8Array(await response.arrayBuffer());
            rootKey = await documentsRootKey();
            var system = window.SentryIQVaultBrowserController.getRecords().find(function (record) { return record && record.type === 'system_config'; });
            var rootKeyId = String(system.documents_root_key_id || '');
            var domainEpoch = 1;
            var contentDekId = bytesToB64url(window.crypto.getRandomValues(new Uint8Array(16)));
            var metadataDekId = bytesToB64url(window.crypto.getRandomValues(new Uint8Array(16)));
            encryptedMetadata = new TextEncoder().encode(JSON.stringify({
                contentObjectId: contentId,
                filename: String(metadata.name || item.name || 'document'),
                mimeType: String(metadata.mime || 'application/octet-stream'),
                size: plaintext.length,
                createdAt: Number(item.created_at) || Date.now(),
                legacySourceId: item.id
            }));
            await window.SentryIQEncryptedDocumentsClient.upload(contentId, plaintext, rootKey, {
                objectId: contentId, role: 'content', domainEpoch: domainEpoch, rootKeyId: rootKeyId, dekId: contentDekId
            });
            contentCreated = true;
            await window.SentryIQEncryptedDocumentsClient.upload(metadataId, encryptedMetadata, rootKey, {
                objectId: metadataId, role: 'metadata', domainEpoch: domainEpoch, rootKeyId: rootKeyId, dekId: metadataDekId
            });
            metadataCreated = true;
            encryptedMetadata.fill(0);
            var csrf = document.querySelector('meta[name="csrf-token"]').content;
            var deleteResponse = await window.fetch('api/documents-legacy.php', {
                method: 'POST', credentials: 'same-origin', cache: 'no-store',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
                body: JSON.stringify({ action: 'delete', id: item.id, csrf_token: csrf })
            });
            var deleted;
            try { deleted = await deleteResponse.json(); } catch (_) { throw new Error('Legacy deletion response is invalid.'); }
            if (!deleteResponse.ok || !deleted || deleted.deleted !== true) {
                throw new Error('Encrypted copy saved, but the old plaintext file could not be removed. Retry migration to remove it safely.');
            }
            await initialize();
            setMessage('Legacy document encrypted in the browser, uploaded as ciphertext, and its old server plaintext copy deleted.');
        } catch (error) {
            if (!metadataCreated) {
                try { await window.SentryIQEncryptedDocumentsClient.remove(metadataId); } catch (_) {}
                if (contentCreated) {
                    try { await window.SentryIQEncryptedDocumentsClient.remove(contentId); } catch (_) {}
                }
            } else {
                // Refresh the encrypted index after the upload has committed, even
                // when legacy-file deletion failed. A retry can then find the
                // committed legacySourceId and remove only the old plaintext.
                try { await initialize(); } catch (_) {}
            }
            setMessage(error && error.message ? error.message : 'Legacy document migration failed; original server copy was kept.');
        } finally {
            if (rootKey) rootKey.fill(0);
            if (plaintext) plaintext.fill(0);
            if (encryptedMetadata) encryptedMetadata.fill(0);
        }
    }

    async function uploadDocument(file) {
        if (!file) throw new Error('Choose a document to upload.');
        var rootKey = await documentsRootKey();
        var contentId = randomId();
        var metadataId = randomId();
        var rootKeyId = window.SentryIQVaultBrowserController.getRecords().find(function (record) {
            return record && record.type === 'system_config';
        }).documents_root_key_id;
        var domainEpoch = 1;
        var contentDekId = bytesToB64url(window.crypto.getRandomValues(new Uint8Array(16)));
        var metadataDekId = bytesToB64url(window.crypto.getRandomValues(new Uint8Array(16)));
        var contentBytes = new Uint8Array(await file.arrayBuffer());
        var metadataBytes = new TextEncoder().encode(JSON.stringify({
            contentObjectId: contentId,
            filename: file.name,
            mimeType: file.type || 'application/octet-stream',
            size: file.size,
            createdAt: Date.now()
        }));
        var contentContext = { objectId: contentId, role: 'content', domainEpoch: domainEpoch, rootKeyId: rootKeyId, dekId: contentDekId };
        var metadataContext = { objectId: metadataId, role: 'metadata', domainEpoch: domainEpoch, rootKeyId: rootKeyId, dekId: metadataDekId };
        var contentCreated = false;
        try {
            await window.SentryIQEncryptedDocumentsClient.upload(contentId, contentBytes, rootKey, contentContext);
            contentCreated = true;
            await window.SentryIQEncryptedDocumentsClient.upload(metadataId, metadataBytes, rootKey, metadataContext);
        } catch (error) {
            if (contentCreated) {
                try { await window.SentryIQEncryptedDocumentsClient.remove(contentId); } catch (_) {}
            }
            throw error;
        } finally {
            rootKey.fill(0);
            contentBytes.fill(0);
            metadataBytes.fill(0);
        }
    }

    async function downloadDocument(item) {
        setMessage('Decrypting document in this browser…');
        var rootKey = await documentsRootKey();
        try {
            var plaintext = await window.SentryIQEncryptedDocumentsClient.download(item.contentId, rootKey);
            var blob = new Blob([plaintext], { type: item.mimeType || 'application/octet-stream' });
            var url = URL.createObjectURL(blob);
            var anchor = document.createElement('a');
            anchor.href = url;
            anchor.download = item.filename || 'document';
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
            new Uint8Array(plaintext).fill(0);
            setMessage('Document decrypted and downloaded. The browser plaintext buffer was cleared.');
        } catch (error) {
            setMessage(error && error.message ? error.message : 'Unable to decrypt document.');
        } finally { rootKey.fill(0); }
    }

    async function deleteDocument(item) {
        if (!window.confirm('Delete this encrypted document and its encrypted metadata?')) return;
        setMessage('Deleting encrypted document objects…');
        try {
            await window.SentryIQEncryptedDocumentsClient.remove(item.contentId);
            await window.SentryIQEncryptedDocumentsClient.remove(item.metadataId);
            documents = documents.filter(function (entry) { return entry.metadataId !== item.metadataId; });
            render();
            setMessage('Encrypted document and metadata deleted.');
        } catch (error) {
            setMessage(error && error.message ? error.message : 'Unable to delete encrypted document.');
        }
    }

    uploadForm.addEventListener('submit', async function (event) {
        event.preventDefault();
        var file = fileInput.files && fileInput.files[0];
        var button = event.submitter;
        if (button) button.disabled = true;
        try {
            setMessage('Encrypting document and metadata locally before upload…');
            await uploadDocument(file);
            fileInput.value = '';
            await initialize();
            setMessage('Document encrypted and uploaded. Server storage contains ciphertext and opaque IDs only.');
        } catch (error) {
            setMessage(error && error.message ? error.message : 'Encrypted document upload failed.');
        } finally { if (button) button.disabled = false; }
    });

    window.SentryIQVaultKeySession.subscribe(function (session) {
        if (session.state === 'locked') {
            documents = [];
            legacyDocuments = [];
            listNode.replaceChildren();
            legacyListNode.replaceChildren();
            fileInput.value = '';
        }
    });

    window.SentryIQEncryptedDocumentsUI = Object.freeze({
        initialize: initialize,
        clear: function () { documents = []; legacyDocuments = []; listNode.replaceChildren(); legacyListNode.replaceChildren(); fileInput.value = ''; }
    });
}());
