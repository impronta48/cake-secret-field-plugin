# SecretField Plugin

Transparent symmetric field encryption for CakePHP 4.5 using `sodium_crypto_secretbox`.

## Features

✅ **Symmetric Encryption** — Uses `sodium_crypto_secretbox` (XChaCha20-Poly1305)  
✅ **Transparent to ORM** — Auto-decrypts on read, auto-encrypts on save  
✅ **Deterministic or Random Nonce** — Configurable for search or maximum security  
✅ **Backward Compatible** — Plaintext values pass through unchanged  
✅ **Legacy Friendly** — Double-encryption protection  
✅ **Single-Prefix Based** — Marks encrypted values for safe identification  

## Installation

The plugin is already integrated into the application. To enable it, set the `SECRET_FIELD_KEY` environment variable:

```bash
# Generate a 32-byte key in base64
php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"

# Add to .env or app_local.php
SECRET_FIELD_KEY=base64:0fo7ABC...def=
```

## Usage

### Enable on a Table

In your Table class `initialize()` method:

```php
use Cake\Core\Configure;

public function initialize(array $config): void
{
    parent::initialize($config);
    
    if (Configure::read('SecretField.key')) {
        $this->addBehavior('SecretField.SecretField', [
            'fields' => ['email'],  // List of fields to encrypt
            'key'    => (string)Configure::read('SecretField.key'),
            'prefix' => 'sf1$',      // Optional: custom prefix
            'deterministic' => true,  // Optional: same plaintext = same ciphertext
            'failOpen' => false,      // Optional: throw on decrypt failure
        ]);
    }
}
```

### In Your Code

```php
// Saving a user
$user = $this->Users->newEntity([
    'email' => 'test@example.com',
    'password' => 'secret'
]);
$this->Users->save($user);

// Database stores: sf1$<base64-encrypted-value>
// But entity has: 'test@example.com' (plaintext)

// Reading a user
$user = $this->Users->get($id);
// $user->email is automatically decrypted to 'test@example.com'
```

## Configuration

### Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `fields` | array | [] | Field names to encrypt |
| `key` | string | '' | 32-byte encryption key (base64 prefixed recommended) |
| `prefix` | string | `sf1$` | Marker for encrypted values in DB |
| `deterministic` | bool | true | Use same nonce for same plaintext (enables search) |
| `failOpen` | bool | false | Return encrypted value on decryption failure instead of throwing |

### Environment Variables

```bash
# .env or .env.local
SECRET_FIELD_KEY=base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
```

### app.php / app_local.php

```php
'SecretField' => [
    'key' => env('SECRET_FIELD_KEY', ''),
],
```

## Security Properties

### At Rest in Database
- **Field value** is encrypted with XChaCha20-Poly1305
- **Nonce** is included in the ciphertext (deterministic or random based on config)
- **Prefix** (`sf1$`) marks encrypted values to prevent double-encryption
- **Authentication tag** ensures integrity

### In Memory (Application)
- **Decrypted plaintext** is available in Entity objects
- **Treated as sensitive** — consider `_hidden` on Entity for JSON serialization
- **No automatic scrubbing** — rely on garbage collection

### Key Management
- **32 bytes required** (256 bits for XChaCha20)
- **Stored outside DB** — via environment variables or secure config
- **Never commit** to version control
- **Rotate carefully** — old ciphertexts won't decrypt with new keys (failOpen option helps)

## Limitations & Considerations

⚠️ **Deterministic mode trade-off**: Using deterministic encryption allows searching by plaintext (e.g., `WHERE email = ...`), but reduces security. Use non-deterministic for maximum confidentiality.

⚠️ **Search on encrypted fields**: Direct SQL equality (`WHERE email = ...`) will NOT work unless deterministic=true.

⚠️ **Index considerations**: Encrypted fields should NOT be indexed. Use deterministic hashing instead if you need lookups.

⚠️ **Null and empty strings**: Passed through unchanged (not encrypted).

⚠️ **Field types**: Only works with string-type fields.

## Tests

Run the crypto cipher tests:

```bash
./vendor/bin/phpunit plugins/SecretField/tests/TestCase/Crypto/SecretBoxCipherTest.php
```

All 12 tests must pass:
- Encryption produces ciphertext
- Decryption recovers plaintext
- Null/empty passthrough
- Deterministic vs. random nonce behavior
- Double-encryption protection
- Invalid key handling

## Best Practice Implementation

```php
// In src/Model/Table/UsersTable.php
use Cake\Core\Configure;

public function initialize(array $config): void
{
    parent::initialize($config);
    
    // Only enable if key is configured
    if (Configure::read('SecretField.key')) {
        $this->addBehavior('SecretField.SecretField', [
            'fields' => ['email'],
            'key' => (string)Configure::read('SecretField.key'),
            'deterministic' => true,  // Allow email search
            'failOpen' => false,       // Fail hard on decrypt errors
        ]);
    }
}
```

```php
// In src/Model/Entity/User.php
protected $_hidden = [
    'password',
    'token',
    'email',  // Hide decrypted email from JSON output
];
```

## Troubleshooting

**Error: "The sodium extension is required"**
- Install php-sodium: `apt-get install php-sodium` or `brew install php@8.2`

**Error: "SecretField key must be exactly 32 bytes"**
- Generate correct key: `php -r "echo base64_encode(random_bytes(32));"`
- Use base64: prefix in config

**Decryption fails with "Unable to decrypt SecretField value"**
- Key mismatch between encryption and decryption
- Data corruption in DB
- Use `failOpen: true` to defer handling

**Search queries return no results**
- Ensure `deterministic: true` is set
- Use `Behavior::beforeFind()` to compare plaintext before query

## License

EUPL-1.2, MobilitySquare 2026 - @impronta48 9/5/2026
