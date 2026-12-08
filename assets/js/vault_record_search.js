(function (root) {
    'use strict';

    function normalizeVaultSearch(value) {
        var text = String(value || '').toLocaleLowerCase();
        return typeof text.normalize === 'function' ? text.normalize('NFD').replace(/[\u0300-\u036f]/g, '') : text;
    }

    function vaultSearchMatches(searchText, query) {
        var normalizedQuery = normalizeVaultSearch(query).trim();
        return normalizedQuery === '' || normalizeVaultSearch(searchText).indexOf(normalizedQuery) !== -1;
    }

    root.normalizeVaultSearch = normalizeVaultSearch;
    root.vaultSearchMatches = vaultSearchMatches;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = { normalizeVaultSearch: normalizeVaultSearch, vaultSearchMatches: vaultSearchMatches };
    }
}(typeof window !== 'undefined' ? window : globalThis));
