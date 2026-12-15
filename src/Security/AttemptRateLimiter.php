<?php

namespace App\Security;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\RateLimiter\RateLimiterFactory;

/**
 * Shared IP + identifier rate limiter for 2FA verification and 2FA resume endpoints.
 */
final class AttemptRateLimiter
{
    public function __construct(
        #[Autowire('%env(APP_SECRET)%')]
        #[\SensitiveParameter]
        private readonly string $secret,
    ) {
    }

    public function isAllowed(
        RateLimiterFactory $ipFactory,
        RateLimiterFactory $identifierFactory,
        Request $request,
        string $identifier,
    ): bool {
        $ipLimit = $ipFactory->create($this->ipKey($request))->consume(0);
        $identifierLimit = $identifierFactory->create($this->identifierKey($request, $identifier))->consume(0);

        return $ipLimit->getRemainingTokens() > 0 && $identifierLimit->getRemainingTokens() > 0;
    }

    public function consumeFailure(
        RateLimiterFactory $ipFactory,
        RateLimiterFactory $identifierFactory,
        Request $request,
        string $identifier,
    ): void {
        $ipFactory->create($this->ipKey($request))->consume(1);
        $identifierFactory->create($this->identifierKey($request, $identifier))->consume(1);
    }

    public function reset(
        RateLimiterFactory $ipFactory,
        RateLimiterFactory $identifierFactory,
        Request $request,
        string $identifier,
    ): void {
        $identifierFactory->create($this->identifierKey($request, $identifier))->reset();
        $ipFactory->create($this->ipKey($request))->consume(-1);
    }

    private function ipKey(Request $request): string
    {
        return $this->hash($request->getClientIp() ?? 'unknown');
    }

    private function identifierKey(Request $request, string $identifier): string
    {
        $normalized = mb_strtolower(trim($identifier));

        return $this->hash($normalized.'|'.($request->getClientIp() ?? 'unknown'));
    }

    private function hash(string $data): string
    {
        return strtr(substr(base64_encode(hash_hmac('sha256', $data, $this->secret, true)), 0, 16), '/+', '._');
    }
}
