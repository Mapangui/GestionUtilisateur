<?php

namespace App\Entity;

use App\Repository\UserRepository;
use Doctrine\ORM\Mapping as ORM;
use Scheb\TwoFactorBundle\Model\BackupCodeInterface;
use Scheb\TwoFactorBundle\Model\Google\TwoFactorInterface;
use Symfony\Bridge\Doctrine\Validator\Constraints\UniqueEntity;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Validator\Constraints as Assert;

#[ORM\Entity(repositoryClass: UserRepository::class)]
#[ORM\UniqueConstraint(name: 'UNIQ_IDENTIFIER_EMAIL', fields: ['email'])]
#[UniqueEntity(fields: ['email'], message: 'There is already an account with this email')]
class User implements UserInterface, PasswordAuthenticatedUserInterface, TwoFactorInterface, BackupCodeInterface
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    private ?int $id = null;

    #[ORM\Column(length: 180)]
    private ?string $email = null;

    /**
     * @var list<string> The user roles
     */
    #[ORM\Column]
    private array $roles = [];

    /**
     * @var string The hashed password
     */
    #[ORM\Column]
    private ?string $password = null;

    #[ORM\Column]
    private bool $enabled = true;

    #[ORM\Column]
    private bool $twoFactorPending = false;

    #[ORM\Column(nullable: true)]
    #[Assert\NotNull(message: 'Veuillez saisir votre âge.', groups: ['registration'])]
    #[Assert\Range(
        min: 13,
        max: 120,
        notInRangeMessage: "L'âge doit être compris entre {{ min }} et {{ max }} ans.",
        groups: ['Default', 'registration'],
    )]
    private ?int $age = null;

    #[ORM\Column(length: 20, nullable: true)]
    #[Assert\NotBlank(message: 'Veuillez saisir votre numéro de téléphone.', groups: ['registration'])]
    #[Assert\Regex(
        pattern: '/^\+[1-9]\d{6,14}$/',
        message: 'Veuillez saisir un numéro au format international (ex. +250791234567).',
        groups: ['Default', 'registration'],
    )]
    private ?string $phoneNumber = null;

    #[ORM\Column(length: 255, nullable: true)]
    private ?string $googleAuthenticatorSecret = null;

    /**
     * @var list<string> SHA-256 hashes of unused backup codes
     */
    #[ORM\Column]
    private array $backupCodes = [];

    /**
     * Mot de passe en clair, non stocké en base.
     * Utilisé pour le formulaire d'inscription et le profil.
     */
    private ?string $plainPassword = null;

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getEmail(): ?string
    {
        return $this->email;
    }

    public function setEmail(string $email): static
    {
        $this->email = $email;

        return $this;
    }

    public function getUserIdentifier(): string
    {
        return (string) $this->email;
    }

    public function getRoles(): array
    {
        $roles = $this->roles;
        $roles[] = 'ROLE_USER';

        return array_unique($roles);
    }

    /**
     * @param list<string> $roles
     */
    public function setRoles(array $roles): static
    {
        $this->roles = $roles;

        return $this;
    }

    public function getPassword(): ?string
    {
        return $this->password;
    }

    public function setPassword(string $password): static
    {
        $this->password = $password;

        return $this;
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    public function setEnabled(bool $enabled): static
    {
        $this->enabled = $enabled;

        return $this;
    }

    public function isTwoFactorPending(): bool
    {
        return $this->twoFactorPending;
    }

    public function setTwoFactorPending(bool $twoFactorPending): static
    {
        $this->twoFactorPending = $twoFactorPending;

        return $this;
    }

    public function getAge(): ?int
    {
        return $this->age;
    }

    public function setAge(?int $age): static
    {
        $this->age = $age;

        return $this;
    }

    public function getPhoneNumber(): ?string
    {
        return $this->phoneNumber;
    }

    public function setPhoneNumber(?string $phoneNumber): static
    {
        $this->phoneNumber = null !== $phoneNumber ? trim($phoneNumber) : null;

        return $this;
    }

    public function getPlainPassword(): ?string
    {
        return $this->plainPassword;
    }

    public function setPlainPassword(?string $plainPassword): static
    {
        $this->plainPassword = $plainPassword;

        return $this;
    }

    public function isGoogleAuthenticatorEnabled(): bool
    {
        return null !== $this->googleAuthenticatorSecret && '' !== $this->googleAuthenticatorSecret;
    }

    public function getGoogleAuthenticatorUsername(): string
    {
        return (string) $this->email;
    }

    public function getGoogleAuthenticatorSecret(): ?string
    {
        return $this->googleAuthenticatorSecret;
    }

    public function setGoogleAuthenticatorSecret(?string $googleAuthenticatorSecret): static
    {
        $this->googleAuthenticatorSecret = $googleAuthenticatorSecret;

        return $this;
    }

    public function isBackupCode(string $code): bool
    {
        $hashedCode = self::hashBackupCode($code);

        foreach ($this->backupCodes as $storedHash) {
            if (hash_equals($storedHash, $hashedCode)) {
                return true;
            }
        }

        return false;
    }

    public function invalidateBackupCode(string $code): void
    {
        $hashedCode = self::hashBackupCode($code);
        $this->backupCodes = array_values(array_filter(
            $this->backupCodes,
            static fn (string $storedHash): bool => !hash_equals($storedHash, $hashedCode),
        ));
    }

    /**
     * @return list<string>
     */
    public function getBackupCodes(): array
    {
        return $this->backupCodes;
    }

    /**
     * @param list<string> $backupCodes
     */
    public function setBackupCodes(array $backupCodes): static
    {
        $this->backupCodes = array_values($backupCodes);

        return $this;
    }

    public function getRemainingBackupCodesCount(): int
    {
        return \count($this->backupCodes);
    }

    public static function hashBackupCode(string $plainCode): string
    {
        $normalized = strtoupper(str_replace(['-', ' '], '', trim($plainCode)));

        return hash('sha256', $normalized);
    }

    public function __serialize(): array
    {
        $data = (array) $this;
        $data["\0" . self::class . "\0password"] = hash('crc32c', $this->password);

        return $data;
    }
}