<?php

namespace App\Security;

use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Endroid\QrCode\Builder\Builder;
use Endroid\QrCode\Writer\SvgWriter;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleAuthenticatorInterface;

/**
 * Manages TOTP 2FA secrets, QR code generation, and one-time backup codes.
 */
final class TwoFactorService
{
    private const int BACKUP_CODES_COUNT = 8;

    public function __construct(
        private readonly GoogleAuthenticatorInterface $googleAuthenticator,
        private readonly EntityManagerInterface $entityManager,
    ) {
    }

    public function generateSecret(): string
    {
        return $this->googleAuthenticator->generateSecret();
    }

    public function buildQrCodeDataUri(User $user, string $secret): string
    {
        $previewUser = $this->withTemporarySecret($user, $secret);
        $qrContent = $this->googleAuthenticator->getQRContent($previewUser);

        $result = (new Builder(
            writer: new SvgWriter(),
            data: $qrContent,
            size: 220,
            margin: 10,
        ))->build();

        return $result->getDataUri();
    }

    public function verifyCode(User $user, string $secret, string $code): bool
    {
        $previewUser = $this->withTemporarySecret($user, $secret);

        return $this->googleAuthenticator->checkCode($previewUser, trim($code));
    }

    /**
     * Enables 2FA with the confirmed secret, activates the account, and returns plaintext one-time backup codes.
     *
     * @return list<string>
     */
    public function enableForUser(User $user, string $secret): array
    {
        $user->setGoogleAuthenticatorSecret($secret);
        $user->setEnabled(true);
        $user->setTwoFactorPending(false);

        return $this->assignFreshBackupCodes($user);
    }

    /**
     * Generates fresh backup codes for a user who already has 2FA enabled.
     *
     * @return list<string>
     */
    public function regenerateBackupCodes(User $user): array
    {
        return $this->assignFreshBackupCodes($user);
    }

    public function disableForUser(User $user): void
    {
        $user->setGoogleAuthenticatorSecret(null);
        $user->setBackupCodes([]);
        $this->entityManager->flush();
    }

    /**
     * @return list<string>
     */
    private function assignFreshBackupCodes(User $user): array
    {
        $plainCodes = [];
        $hashedCodes = [];

        for ($i = 0; $i < self::BACKUP_CODES_COUNT; ++$i) {
            $raw = strtoupper(bin2hex(random_bytes(4)));
            $formatted = substr($raw, 0, 4).'-'.substr($raw, 4, 4);
            $plainCodes[] = $formatted;
            $hashedCodes[] = User::hashBackupCode($formatted);
        }

        $user->setBackupCodes($hashedCodes);
        $this->entityManager->flush();

        return $plainCodes;
    }

    private function withTemporarySecret(User $user, string $secret): User
    {
        // Clone so Doctrine does not persist an unconfirmed secret on the managed User entity.
        $previewUser = clone $user;
        $previewUser->setGoogleAuthenticatorSecret($secret);

        return $previewUser;
    }
}
