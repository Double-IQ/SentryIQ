(function (root) {
    'use strict';

    var API = 'api/documents-ciphertext.php';
    var PROTOCOL = 'SENTRYIQ-DOCUMENT-CIPHERTEXT-V1';

    function bytesToBase64Url(bytes) {
        var binary = '';
        for (var offset = 0; offset < bytes.length; offset += 0x8000) {
            binary += String.fromCharCode.apply(null, bytes.subarray(offset, offset + 0x8000));
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    function base64UrlToBytes(value) {
        if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Document envelope header encoding is invalid.');
        var binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        if (bytesToBase64Url(bytes) !== value) throw new Error('Document envelope header is not canonical.');
        return bytes;
    }

    function csrfToken() {
        var node = root.document && root.document.querySelector('meta[name="csrf-token"]');
        if (!node) throw new Error('Documents CSRF token is unavailable.');
        var token = node.getAttribute('content') || '';
        if (token.length < 16 || token.length > 256) throw new Error('Documents CSRF token is invalid.');
        return token;
    }

    function validateId(id) {
        if (typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id)) throw new Error('Invalid opaque document identifier.');
    }

    function requireCrypto() {
        if (!root.SentryIQDocumentsCrypto) throw new Error('Client-side Documents cryptography is unavailable.');
    }

    async function list() {
        var response = await root.fetch(API, { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' } });
        var payload;
        try { payload = await response.json(); } catch (_) { throw new Error('Encrypted Documents index is invalid.'); }
        if (!response.ok || !payload || payload.protocol !== PROTOCOL || !Array.isArray(payload.documents)) {
            throw new Error(payload && payload.error ? payload.error : 'Unable to list encrypted Documents.');
        }
        return payload.documents.filter(function (item) {
            return item && /^[a-f0-9]{32}$/.test(item.id) && item.envelope &&
                item.envelope.object_id === item.id && ['content', 'metadata'].includes(item.envelope.role);
        });
    }

    async function upload(id, plaintext, rootKey, context) {
        requireCrypto();
        validateId(id);
        if (!(plaintext instanceof Uint8Array) || plaintext.length < 1) throw new TypeError('Document plaintext must be a non-empty Uint8Array.');
        if (!context || context.objectId !== id || !['content', 'metadata'].includes(context.role)) throw new TypeError('Document encryption context must bind the upload ID and a supported role.');
        var keyCopy = new Uint8Array(rootKey);
        var encrypted;
        try {
            encrypted = await root.SentryIQDocumentsCrypto.encrypt(plaintext, keyCopy, context);
            var headerBytes = new TextEncoder().encode(JSON.stringify(encrypted.envelope));
            var response = await root.fetch(API + '?id=' + encodeURIComponent(id), {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: {
                    'Content-Type': 'application/octet-stream',
                    'X-CSRF-Token': csrfToken(),
                    'X-SentryIQ-Document-Envelope': bytesToBase64Url(headerBytes)
                },
                body: encrypted.ciphertext
            });
            var result;
            try { result = await response.json(); } catch (_) { throw new Error('Encrypted Documents upload response is invalid.'); }
            if (!response.ok || !result || result.protocol !== PROTOCOL || result.id !== id) {
                var error = new Error(result && result.error ? result.error : 'Encrypted Documents upload failed.');
                error.status = response.status;
                throw error;
            }
            return result;
        } finally {
            keyCopy.fill(0);
            plaintext.fill(0);
            if (encrypted && encrypted.ciphertext) encrypted.ciphertext.fill(0);
        }
    }

    async function downloadObject(id, rootKey, expectedRole) {
        requireCrypto();
        validateId(id);
        var response = await root.fetch(API + '?id=' + encodeURIComponent(id), {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'application/octet-stream' }
        });
        if (!response.ok) throw new Error('Encrypted Documents download failed (' + response.status + ').');
        var header = response.headers.get('X-SentryIQ-Document-Envelope');
        if (!header || header.length > 8192) throw new Error('Encrypted Documents envelope header is missing or oversized.');
        var envelopeBytes = base64UrlToBytes(header);
        var envelope;
        try { envelope = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(envelopeBytes)); }
        catch (_) { throw new Error('Encrypted Documents envelope header is invalid JSON.'); }
        if (!envelope || envelope.object_id !== id || envelope.role !== expectedRole) throw new Error('Encrypted Documents envelope is bound to another object or role.');
        var ciphertext = new Uint8Array(await response.arrayBuffer());
        var keyCopy = new Uint8Array(rootKey);
        try {
            var context = {
                objectId: envelope.object_id,
                role: envelope.role,
                domainEpoch: envelope.domain_epoch,
                rootKeyId: envelope.root_key_id,
                dekId: envelope.dek_id
            };
            var plaintext = await root.SentryIQDocumentsCrypto.decrypt(ciphertext, envelope, keyCopy, context);
            ciphertext.fill(0);
            return plaintext;
        } catch (error) {
            ciphertext.fill(0);
            throw error;
        } finally {
            keyCopy.fill(0);
        }
    }

    async function download(id, rootKey) { return downloadObject(id, rootKey, 'content'); }
    async function downloadMetadata(id, rootKey) { return downloadObject(id, rootKey, 'metadata'); }

    async function remove(id) {
        validateId(id);
        var response = await root.fetch(API + '?id=' + encodeURIComponent(id), {
            method: 'DELETE',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { 'X-CSRF-Token': csrfToken(), Accept: 'application/json' }
        });
        var result;
        try { result = await response.json(); } catch (_) { throw new Error('Encrypted Documents delete response is invalid.'); }
        if (!response.ok || !result || result.protocol !== PROTOCOL || result.deleted !== true) {
            throw new Error(result && result.error ? result.error : 'Encrypted Documents delete failed.');
        }
        return true;
    }

    root.SentryIQEncryptedDocumentsClient = Object.freeze({
        list: list,
        upload: upload,
        download: download,
        downloadMetadata: downloadMetadata,
        remove: remove
    });
}(typeof window !== 'undefined' ? window : globalThis));
