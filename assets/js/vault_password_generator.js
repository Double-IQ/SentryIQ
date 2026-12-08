(function (root) {
    'use strict';

    function secureVaultRandomIndex(maxExclusive) {
        if (!Number.isSafeInteger(maxExclusive) || maxExclusive < 1 || maxExclusive > 256) {
            throw new RangeError('Random index bound is invalid.');
        }
        var limit = Math.floor(256 / maxExclusive) * maxExclusive;
        var bytes = new Uint8Array(64);
        for (var attempt = 0; attempt < 1024; attempt++) {
            root.crypto.getRandomValues(bytes);
            for (var i = 0; i < bytes.length; i++) {
                if (bytes[i] < limit) return bytes[i] % maxExclusive;
            }
        }
        throw new Error('Secure random selection could not complete.');
    }

    function generateVaultPassword(length) {
        length = length === undefined ? 24 : length;
        if (!Number.isSafeInteger(length) || length < 16 || length > 64) {
            throw new RangeError('Generated password length must be between 16 and 64 characters.');
        }
        if (!root.crypto || typeof root.crypto.getRandomValues !== 'function') {
            throw new Error('A cryptographically secure random source is unavailable.');
        }

        var classes = [
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
            'abcdefghijklmnopqrstuvwxyz',
            '0123456789',
            '!@#$%^&*()-_=+[]{};:,.?'
        ];
        var alphabet = classes.join('');
        var result = classes.map(function (set) {
            return set[secureVaultRandomIndex(set.length)];
        });
        while (result.length < length) {
            result.push(alphabet[secureVaultRandomIndex(alphabet.length)]);
        }
        for (var i = result.length - 1; i > 0; i--) {
            var j = secureVaultRandomIndex(i + 1);
            var temporary = result[i];
            result[i] = result[j];
            result[j] = temporary;
        }
        return result.join('');
    }

    root.generateVaultPassword = generateVaultPassword;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = { generateVaultPassword: generateVaultPassword };
    }
}(typeof window !== 'undefined' ? window : globalThis));
