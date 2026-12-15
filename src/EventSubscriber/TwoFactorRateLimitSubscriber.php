<?php

namespace App\EventSubscriber;

use App\Security\AttemptRateLimiter;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvent;
use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;

/**
 * Throttles /2fa_check attempts (5 failures per 15 minutes by IP and user).
 */
final class TwoFactorRateLimitSubscriber implements EventSubscriberInterface
{
    private const string ATTR_BLOCKED = '_2fa_rate_limited';

    public function __construct(
        private readonly AttemptRateLimiter $rateLimiter,
        #[Autowire(service: 'limiter.two_factor_check_ip')]
        private readonly RateLimiterFactory $ipLimiterFactory,
        #[Autowire(service: 'limiter.two_factor_check_user')]
        private readonly RateLimiterFactory $userLimiterFactory,
    ) {
    }

    public function onAttempt(TwoFactorAuthenticationEvent $event): void
    {
        $request = $event->getRequest();
        $identifier = $event->getToken()->getUserIdentifier();

        if (!$this->rateLimiter->isAllowed($this->ipLimiterFactory, $this->userLimiterFactory, $request, $identifier)) {
            $request->attributes->set(self::ATTR_BLOCKED, true);

            throw new CustomUserMessageAuthenticationException(
                'Trop de tentatives 2FA échouées. Veuillez réessayer dans quelques minutes.',
            );
        }
    }

    public function onFailure(TwoFactorAuthenticationEvent $event): void
    {
        $request = $event->getRequest();
        if ($request->attributes->getBoolean(self::ATTR_BLOCKED)) {
            return;
        }

        $this->rateLimiter->consumeFailure(
            $this->ipLimiterFactory,
            $this->userLimiterFactory,
            $request,
            $event->getToken()->getUserIdentifier(),
        );
    }

    public function onSuccess(TwoFactorAuthenticationEvent $event): void
    {
        $this->rateLimiter->reset(
            $this->ipLimiterFactory,
            $this->userLimiterFactory,
            $event->getRequest(),
            $event->getToken()->getUserIdentifier(),
        );
    }

    public static function getSubscribedEvents(): array
    {
        return [
            TwoFactorAuthenticationEvents::ATTEMPT => 'onAttempt',
            TwoFactorAuthenticationEvents::FAILURE => 'onFailure',
            TwoFactorAuthenticationEvents::SUCCESS => 'onSuccess',
        ];
    }
}
