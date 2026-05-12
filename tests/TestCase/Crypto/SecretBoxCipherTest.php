<?php
declare(strict_types=1);

namespace SecretField\Test\TestCase\Crypto;

use PHPUnit\Framework\TestCase;
use SecretField\Crypto\SecretBoxCipher;

class SecretBoxCipherTest extends TestCase
{
    private string $testKey = 'base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';

    private SecretBoxCipher $cipher;

    protected function setUp(): void
    {
        parent::setUp();
        $this->cipher = new SecretBoxCipher($this->testKey, 'sf1$', true, false);
    }

    public function testEncryptPlaintextReturnsEncryptedCiphertext(): void
    {
        $plaintext = 'hello@example.com';
        $encrypted = $this->cipher->encrypt($plaintext);

        $this->assertNotNull($encrypted);
        $this->assertStringStartsWith('sf1$', $encrypted);
        $this->assertNotSame($plaintext, $encrypted);
    }

    public function testEncryptNullReturnsNull(): void
    {
        $encrypted = $this->cipher->encrypt(null);
        $this->assertNull($encrypted);
    }

    public function testEncryptEmptyStringReturnsEmptyString(): void
    {
        $encrypted = $this->cipher->encrypt('');
        $this->assertSame('', $encrypted);
    }

    public function testDecryptEncryptedValueReturnsPlaintext(): void
    {
        $plaintext = 'secret@example.com';
        $encrypted = $this->cipher->encrypt($plaintext);

        $decrypted = $this->cipher->decrypt($encrypted);
        $this->assertSame($plaintext, $decrypted);
    }

    public function testDecryptNullReturnsNull(): void
    {
        $decrypted = $this->cipher->decrypt(null);
        $this->assertNull($decrypted);
    }

    public function testDecryptEmptyStringReturnsEmptyString(): void
    {
        $decrypted = $this->cipher->decrypt('');
        $this->assertSame('', $decrypted);
    }

    public function testDecryptPlaintextPassthroughReturnsOriginal(): void
    {
        $plaintext = 'notencrypted@example.com';
        $decrypted = $this->cipher->decrypt($plaintext);

        $this->assertSame($plaintext, $decrypted);
    }

    public function testDeterministicEncryptionProducesSameResultForSamePlaintext(): void
    {
        $plaintext = 'deterministic@example.com';

        $encrypted1 = $this->cipher->encrypt($plaintext);
        $encrypted2 = $this->cipher->encrypt($plaintext);

        $this->assertSame($encrypted1, $encrypted2);
    }

    public function testNonDeterministicEncryptionProducesDifferentResultsForSamePlaintext(): void
    {
        $cipher = new SecretBoxCipher($this->testKey, 'sf1$', false, false);
        $plaintext = 'random@example.com';

        $encrypted1 = $cipher->encrypt($plaintext);
        $encrypted2 = $cipher->encrypt($plaintext);

        $this->assertNotSame($encrypted1, $encrypted2);
        $this->assertSame($plaintext, $cipher->decrypt($encrypted1));
        $this->assertSame($plaintext, $cipher->decrypt($encrypted2));
    }

    public function testAlreadyEncryptedValueIsNotDoubleEncrypted(): void
    {
        $plaintext = 'test@example.com';
        $encrypted = $this->cipher->encrypt($plaintext);

        $doubleEncrypted = $this->cipher->encrypt($encrypted);
        $this->assertSame($encrypted, $doubleEncrypted);
    }

    public function testInvalidKeyThrowsRuntimeException(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('SecretField key must be exactly 32 bytes');

        new SecretBoxCipher('tooshort', 'sf1$', true, false);
    }

    public function testCustomPrefixWorks(): void
    {
        $cipher = new SecretBoxCipher($this->testKey, 'custom$', true, false);
        $plaintext = 'test@example.com';
        $encrypted = $cipher->encrypt($plaintext);

        $this->assertStringStartsWith('custom$', $encrypted);

        $decrypted = $cipher->decrypt($encrypted);
        $this->assertSame($plaintext, $decrypted);
    }
}
