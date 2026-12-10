<?php

declare(strict_types=1);

if (!function_exists('sodium_crypto_pwhash')) {
    throw new RuntimeException('PHP Sodium is required for the Argon2id interoperability vector.');
}

$password = "SentryIQ interop test 🔐";
$salt = hex2bin('000102030405060708090a0b0c0d0e0f');
if (!is_string($salt) || strlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
    throw new RuntimeException('Invalid deterministic Argon2id vector salt.');
}

$actual = sodium_crypto_pwhash(
    32,
    $password,
    $salt,
    3,
    32 * 1024 * 1024,
    SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
);
$expected = '44a4ab4f982d97539ba49b37f9757597003ec053e8d8134ea891212031cd7f3a';
if (!hash_equals($expected, bin2hex($actual))) {
    throw new RuntimeException('PHP Argon2id13 output no longer matches the pinned browser interoperability vector.');
}

sodium_memzero($password);
sodium_memzero($actual);
echo "PHP Argon2id13 interoperability vector passed.\n";
