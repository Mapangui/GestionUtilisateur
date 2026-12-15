<?php

namespace App\Security;

use App\Entity\User;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAccountStatusException;
use Symfony\Component\Security\Core\User\UserCheckerInterface;
use Symfony\Component\Security\Core\User\UserInterface;

class UserChecker implements UserCheckerInterface
{
    public function checkPreAuth(UserInterface $user): void
    {
        if (!$user instanceof User) {
            return;
        }

        // Only reject admin-blocked accounts prior to password verification.
        // Pending 2FA accounts are checked in checkPostAuth() so wrong passwords never leak account existence.
        if (!$user->isEnabled() && !$user->isTwoFactorPending()) {
            throw new CustomUserMessageAccountStatusException('Votre compte est bloqué.');
        }
    }

    public function checkPostAuth(UserInterface $user, ?TokenInterface $token = null): void
    {
        if (!$user instanceof User) {
            return;
        }

        if (!$user->isEnabled()) {
            if ($user->isTwoFactorPending()) {
                throw new CustomUserMessageAccountStatusException(
                    'Votre inscription n\'est pas finalisée : finalisez votre 2FA via /2fa/resume.',
                );
            }

            throw new CustomUserMessageAccountStatusException('Votre compte est bloqué.');
        }
    }
}
