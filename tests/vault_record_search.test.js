'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeVaultSearch, vaultSearchMatches } = require('../assets/js/vault_record_search.js');

test('normalizes case and diacritics for client-side record search', () => {
    assert.equal(normalizeVaultSearch('Café Login'), 'cafe login');
    assert.equal(vaultSearchMatches('Café Login — user@example.test', 'CAFE'), true);
    assert.equal(vaultSearchMatches('Café Login — user@example.test', 'user@example'), true);
    assert.equal(vaultSearchMatches('Café Login — user@example.test', 'unmatched'), false);
    assert.equal(vaultSearchMatches('Café Login', '   '), true);
});
