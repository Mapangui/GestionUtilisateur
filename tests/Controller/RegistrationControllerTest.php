<?php

namespace App\Tests\Controller;

use App\Entity\ResetPasswordRequest;
use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleTotpFactory;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class RegistrationControllerTest extends WebTestCase
{
    private KernelBrowser $client;
    private EntityManagerInterface $manager;

    protected function setUp(): void
    {
        $this->client = static::createClient();
        $container = static::getContainer();
        $this->manager = $container->get('doctrine')->getManager();

        $this->manager->createQuery('DELETE FROM '.ResetPasswordRequest::class)->execute();
        $this->manager->createQuery('DELETE FROM '.User::class)->execute();

        $container->get('cache.rate_limiter')->clear();
        $container->get('cache.app')->clear();
    }

    public function testRegistrationRejectsInvalidAgeAndPhoneNumber(): void
    {
        $this->client->request('GET', '/register');
        self::assertResponseIsSuccessful();

        $this->client->submitForm("S'inscrire et configurer la 2FA", [
            'registration_form[email]' => 'invalid@example.com',
            'registration_form[age]' => 10,
            'registration_form[phoneNumber]' => '0791234567',
            'registration_form[plainPassword]' => 'password123',
            'registration_form[agreeTerms]' => true,
        ]);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('form[name="registration_form"]', '13');
        self::assertSelectorTextContains('form[name="registration_form"]', '+250791234567');
        self::assertNull($this->manager->getRepository(User::class)->findOneBy(['email' => 'invalid@example.com']));
    }

    public function testRegistrationRequiresTwoFactorValidationBeforeAccountActivation(): void
    {
        $this->client->request('GET', '/register');

        $this->client->submitForm("S'inscrire et configurer la 2FA", [
            'registration_form[email]' => 'newuser@example.com',
            'registration_form[age]' => 24,
            'registration_form[phoneNumber]' => '+250791234567',
            'registration_form[plainPassword]' => 'password123',
            'registration_form[agreeTerms]' => true,
        ]);

        self::assertResponseRedirects('/2fa/register-setup');
        $crawler = $this->client->followRedirect();
        self::assertResponseIsSuccessful();

        // Account exists in DB but is inactive and pending 2FA.
        $user = $this->manager->getRepository(User::class)->findOneBy(['email' => 'newuser@example.com']);
        self::assertInstanceOf(User::class, $user);
        self::assertFalse($user->isEnabled());
        self::assertTrue($user->isTwoFactorPending());
        self::assertSame(24, $user->getAge());
        self::assertSame('+250791234567', $user->getPhoneNumber());

        $secret = trim($crawler->filter('code.user-select-all')->text());
        self::assertNotEmpty($secret);

        // Invalid TOTP code does not activate account.
        $this->client->submitForm('Valider et activer la 2FA', [
            'two_factor_setup[code]' => '000000',
        ]);
        self::assertResponseStatusCodeSame(422);

        $this->manager->clear();
        $user = $this->manager->getRepository(User::class)->findOneBy(['email' => 'newuser@example.com']);
        self::assertFalse($user->isEnabled());
        self::assertNull($user->getGoogleAuthenticatorSecret());

        // Valid TOTP code activates account, encrypts secret in DB, and reveals 8 backup codes.
        $previewUser = clone $user;
        $previewUser->setGoogleAuthenticatorSecret($secret);
        /** @var GoogleTotpFactory $totpFactory */
        $totpFactory = static::getContainer()->get('scheb_two_factor.security.google_totp_factory');
        $validCode = $totpFactory->createTotpForUser($previewUser)->now();

        $this->client->submitForm('Valider et activer la 2FA', [
            'two_factor_setup[code]' => $validCode,
        ]);
        self::assertResponseRedirects('/2fa/register-setup');

        $crawler = $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('.badge.bg-success', 'Compte activé');
        self::assertCount(8, $crawler->filter('.alert-warning code'));

        $this->manager->clear();
        $activatedUser = $this->manager->getRepository(User::class)->findOneBy(['email' => 'newuser@example.com']);
        self::assertTrue($activatedUser->isEnabled());
        self::assertFalse($activatedUser->isTwoFactorPending());
        self::assertTrue($activatedUser->isGoogleAuthenticatorEnabled());

        $rawDbSecret = $this->manager->getConnection()->fetchOne(
            'SELECT google_authenticator_secret FROM user WHERE id = ?',
            [$activatedUser->getId()],
        );
        self::assertIsString($rawDbSecret);
        self::assertStringStartsWith('enc:v1:', $rawDbSecret);
    }

    public function testPendingUserCannotLoginAndCanResumeWithRateLimiting(): void
    {
        $this->client->request('GET', '/register');
        $this->client->submitForm("S'inscrire et configurer la 2FA", [
            'registration_form[email]' => 'pending@example.com',
            'registration_form[age]' => 28,
            'registration_form[phoneNumber]' => '+33612345678',
            'registration_form[plainPassword]' => 'password123',
            'registration_form[agreeTerms]' => true,
        ]);

        // Simulate user closing browser (new client session) before confirming 2FA.
        $this->client->restart();
        $this->client->followRedirects();

        // Wrong password on /login must NOT reveal /2fa/resume (anti-enumeration).
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Se connecter')->form([
            'email' => 'pending@example.com',
            'password' => 'wrong-password',
        ]));
        self::assertStringNotContainsString('/2fa/resume', $this->client->getCrawler()->filter('.alert-danger')->text());

        // Correct password on /login reveals the resume instruction after password check.
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Se connecter')->form([
            'email' => 'pending@example.com',
            'password' => 'password123',
        ]));
        self::assertStringContainsString('/2fa/resume', $this->client->getCrawler()->filter('.alert-danger')->text());

        // 5 failed attempts on /2fa/resume trigger rate limiting (429 on 6th).
        $this->client->followRedirects(false);
        for ($i = 0; $i < 5; ++$i) {
            $crawler = $this->client->request('GET', '/2fa/resume');
            $this->client->submit($crawler->selectButton('Reprendre la configuration 2FA')->form([
                'two_factor_resume[email]' => 'pending@example.com',
                'two_factor_resume[password]' => 'wrong-password',
            ]));
            self::assertResponseStatusCodeSame(422);
        }

        $crawler = $this->client->request('GET', '/2fa/resume');
        $this->client->submit($crawler->selectButton('Reprendre la configuration 2FA')->form([
            'two_factor_resume[email]' => 'pending@example.com',
            'two_factor_resume[password]' => 'password123',
        ]));
        self::assertResponseStatusCodeSame(429);
    }
}
