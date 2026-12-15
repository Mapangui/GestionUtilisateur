<?php

namespace App\Doctrine;

use App\Entity\User;
use App\Security\TotpSecretEncryptor;
use Doctrine\Bundle\DoctrineBundle\Attribute\AsEntityListener;
use Doctrine\ORM\Event\PreUpdateEventArgs;
use Doctrine\ORM\Events;

/**
 * Transparently encrypts User::$googleAuthenticatorSecret in DB and decrypts it in memory.
 */
#[AsEntityListener(event: Events::postLoad, method: 'postLoad', entity: User::class)]
#[AsEntityListener(event: Events::prePersist, method: 'prePersist', entity: User::class)]
#[AsEntityListener(event: Events::postPersist, method: 'postPersist', entity: User::class)]
#[AsEntityListener(event: Events::preUpdate, method: 'preUpdate', entity: User::class)]
#[AsEntityListener(event: Events::postUpdate, method: 'postUpdate', entity: User::class)]
final class UserTotpSecretEncryptionListener
{
    public function __construct(
        private readonly TotpSecretEncryptor $encryptor,
    ) {
    }

    public function postLoad(User $user): void
    {
        $user->setGoogleAuthenticatorSecret(
            $this->encryptor->decrypt($user->getGoogleAuthenticatorSecret()),
        );
    }

    public function prePersist(User $user): void
    {
        $user->setGoogleAuthenticatorSecret(
            $this->encryptor->encrypt($user->getGoogleAuthenticatorSecret()),
        );
    }

    public function postPersist(User $user): void
    {
        $user->setGoogleAuthenticatorSecret(
            $this->encryptor->decrypt($user->getGoogleAuthenticatorSecret()),
        );
    }

    public function preUpdate(User $user, PreUpdateEventArgs $args): void
    {
        if (!$args->hasChangedField('googleAuthenticatorSecret')) {
            $user->setGoogleAuthenticatorSecret(
                $this->encryptor->encrypt($user->getGoogleAuthenticatorSecret()),
            );

            return;
        }

        $oldValue = $args->getOldValue('googleAuthenticatorSecret');
        $newValue = $args->getNewValue('googleAuthenticatorSecret');

        if (null === $newValue || '' === $newValue) {
            $user->setGoogleAuthenticatorSecret(null);

            return;
        }

        // Preserve existing ciphertext when the underlying plaintext secret did not actually change.
        if (
            \is_string($oldValue)
            && $this->encryptor->isEncrypted($oldValue)
            && $this->encryptor->decrypt($oldValue) === $newValue
        ) {
            $user->setGoogleAuthenticatorSecret($oldValue);

            return;
        }

        $user->setGoogleAuthenticatorSecret(
            $this->encryptor->encrypt($newValue),
        );
    }

    public function postUpdate(User $user): void
    {
        $user->setGoogleAuthenticatorSecret(
            $this->encryptor->decrypt($user->getGoogleAuthenticatorSecret()),
        );
    }
}
