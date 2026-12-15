<?php

namespace App\Security;

use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Authenticated AES-256-GCM encryption for TOTP secrets stored in database.
 */
final class TotpSecretEncryptor
{
    private const string CIPHER = 'aes-256-gcm';
    private const string PREFIX = 'enc:v1:';
    private const int IV_LENGTH = 12;
    private const int TAG_LENGTH = 16;

    private readonly string $binaryKey;

    public function __construct(
        #[Autowire('%env(TOTP_ENCRYPTION_KEY)%')]
        #[\SensitiveParameter]
        string $encryptionKey,
    ) {
        if ('' === trim($encryptionKey)) {
            throw new \InvalidArgumentException('TOTP_ENCRYPTION_KEY must not be empty.');
        }

        // Derive a fixed 32-byte binary key regardless of hex/passphrase format.
        $this->binaryKey = hash('sha256', $encryptionKey, true);
    }

    public function isEncrypted(?string $value): bool
    {
        return null !== $value && str_starts_with($value, self::PREFIX);
    }

    public function encrypt(?string $plaintext): ?string
    {
        if (null === $plaintext || '' === $plaintext) {
            return $plaintext;
        }

        if ($this->isEncrypted($plaintext)) {
            return $plaintext;
        }

        $iv = random_bytes(self::IV_LENGTH);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->binaryKey,
            \OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '',
            self::TAG_LENGTH,
        );

        if (false === $ciphertext || '' === $tag) {
            throw new \RuntimeException('Unable to encrypt TOTP secret.');
        }

        return self::PREFIX.base64_encode($iv.$tag.$ciphertext);
    }

    public function decrypt(?string $payload): ?string
    {
        if (null === $payload || '' === $payload) {
            return $payload;
        }

        if (!$this->isEncrypted($payload)) {
            return $payload;
        }

        $decoded = base64_decode(substr($payload, \strlen(self::PREFIX)), true);
        if (false === $decoded || \strlen($decoded) <= self::IV_LENGTH + self::TAG_LENGTH) {
            throw new \RuntimeException('Invalid encrypted TOTP secret payload.');
        }

        $iv = substr($decoded, 0, self::IV_LENGTH);
        $tag = substr($decoded, self::IV_LENGTH, self::TAG_LENGTH);
        $ciphertext = substr($decoded, self::IV_LENGTH + self::TAG_LENGTH);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->binaryKey,
            \OPENSSL_RAW_DATA,
            $iv,
            $tag,
        );

        if (false === $plaintext) {
            throw new \RuntimeException('Unable to decrypt TOTP secret.');
        }

        return $plaintext;
    }
}
