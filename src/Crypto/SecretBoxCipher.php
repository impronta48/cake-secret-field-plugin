<?php
declare(strict_types=1);

//<editor-fold desc="Preamble">
/**
 * EMMA(tm) : Electronic Mobility Management Applications
 * Copyright (c) 5T Torino, Regione Piemonte, Città Metropolitana di Torino
 *
 * SPDX-License-Identifier: EUPL-1.2
 * For full copyright and license information, please see the LICENSE.txt
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright Copyright (c) 5T - https://5t.torino.it
 * @link      https://emma.5t.torino.it
 * @author    Massimo INFUNTI - https://github.com/impronta48
 * @license   https://eupl.eu/1.2/it/ EUPL-1.2 license
 */
//</editor-fold>

namespace SecretField\Crypto;

use RuntimeException;

class SecretBoxCipher
{
    private string $key;

    private string $prefix;

    private bool $deterministic;

    private bool $failOpen;

    public function __construct(string $key, string $prefix = 'sf1$', bool $deterministic = true, bool $failOpen = false)
    {
        if (!function_exists('sodium_crypto_secretbox')) {
            throw new RuntimeException('The sodium extension is required.');
        }

        $resolvedKey = $this->resolveKey($key);
        if (strlen($resolvedKey) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('SecretField key must be exactly 32 bytes.');
        }

        $this->key = $resolvedKey;
        $this->prefix = $prefix;
        $this->deterministic = $deterministic;
        $this->failOpen = $failOpen;
    }

    public function encrypt(?string $plaintext): ?string
    {
        if ($plaintext === null || $plaintext === '') {
            return $plaintext;
        }
        if ($this->isEncrypted($plaintext)) {
            return $plaintext;
        }

        $nonce = $this->deterministic
            ? sodium_crypto_generichash($plaintext, $this->deriveSubKey('nonce'), SODIUM_CRYPTO_SECRETBOX_NONCEBYTES)
            : random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        $ciphertext = sodium_crypto_secretbox($plaintext, $nonce, $this->key);

        return $this->prefix . base64_encode($nonce . $ciphertext);
    }

    public function decrypt(?string $storedValue): ?string
    {
        if ($storedValue === null || $storedValue === '') {
            return $storedValue;
        }
        if (!$this->isEncrypted($storedValue)) {
            return $storedValue;
        }

        $payload = substr($storedValue, strlen($this->prefix));
        $decoded = base64_decode($payload, true);

        if ($decoded === false || strlen($decoded) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return $this->handleFailure($storedValue);
        }

        $nonce = substr($decoded, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = substr($decoded, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plaintext = sodium_crypto_secretbox_open($ciphertext, $nonce, $this->key);

        if ($plaintext === false) {
            return $this->handleFailure($storedValue);
        }

        return $plaintext;
    }

    private function isEncrypted(string $value): bool
    {
        return strncmp($value, $this->prefix, strlen($this->prefix)) === 0;
    }

    private function deriveSubKey(string $context): string
    {
        return sodium_crypto_generichash($context, $this->key, SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }

    private function resolveKey(string $rawKey): string
    {
        if ($rawKey === '') {
            throw new RuntimeException('SecretField key is empty. Configure SECRET_FIELD_KEY in env/app_local.php.');
        }

        if (strncmp($rawKey, 'base64:', 7) === 0) {
            $decoded = base64_decode(substr($rawKey, 7), true);
            if ($decoded === false) {
                throw new RuntimeException('Invalid base64 key format for SecretField.');
            }

            return $decoded;
        }

        return $rawKey;
    }

    private function handleFailure(string $value): ?string
    {
        if ($this->failOpen) {
            return $value;
        }

        throw new RuntimeException('Unable to decrypt SecretField value. Check key and data integrity.');
    }
}
