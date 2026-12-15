<?php

namespace App\Tests\Controller;

use App\Entity\ResetPasswordRequest;
use App\Entity\User;
use App\Security\TotpSecretEncryptor;
use App\Security\TwoFactorService;
use Doctrine\ORM\EntityManagerInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Google\GoogleTotpFactory;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class TwoFactorControllerTest extends WebTestCase
{
    private KernelBrowser $client;
    private EntityManagerInterface $manager;
    private UserPasswordHasherInterface $passwordHasher;

    protected function setUp(): void
    {
        $this->client = static::createClient();
        $container = static::getContainer();
        $this->manager = $container->get('doctrine')->getManager();
        $this->passwordHasher = $container->get(UserPasswordHasherInterface::class);

        $this->manager->createQuery('DELETE FROM '.ResetPasswordRequest::class)->execute();
        $this->manager->createQuery('DELETE FROM '.User::class)->execute();

        $container->get('cache.rate_limiter')->clear();
        $container->get('cache.app')->clear();
    }

    public function testUserWithoutTwoFactorIsForcedToSetupAndCannotDisable(): void
    {
        $user = $this->createUser('no2fa@example.com');

        $this->client->followRedirects();
        $this->submitLogin('no2fa@example.com', 'password123');

        // Forced immediately to /2fa/setup even when requesting profile or user detail.
        self::assertRouteSame('app_2fa_setup');
        $this->client->request('GET', '/profile');
        self::assertRouteSame('app_2fa_setup');
        $this->client->request('GET', '/user/'.$user->getId());
        self::assertRouteSame('app_2fa_setup');

        // /2fa/disable no longer exists.
        $this->client->request('POST', '/2fa/disable');
        self::assertResponseStatusCodeSame(404);

        // User can still logout while forced to setup 2FA.
        $this->client->request('GET', '/logout');
        self::assertRouteSame('app_login');
    }

    public function testExistingUserWithNullProfileFieldsLogsInWithTwoFactorAndCompletesProfile(): void
    {
        $user = $this->createUser('existing@example.com');
        $twoFactorService = static::getContainer()->get(TwoFactorService::class);
        $secret = $twoFactorService->generateSecret();
        $twoFactorService->enableForUser($user, $secret);

        $this->client->followRedirects();
        $this->submitLogin('existing@example.com', 'password123');
        self::assertRouteSame('2fa_login');

        $validCode = $this->generateCurrentTotpCode($this->reloadUser($user), $secret);
        $this->client->submitForm('Vérifier', [
            '_auth_code' => $validCode,
        ]);

        self::assertResponseIsSuccessful();
        self::assertRouteSame('app_user_show');
        self::assertSelectorTextContains('.alert-info', 'Complétez votre profil');

        // Complete age and phoneNumber on /profile -> banner disappears.
        $this->client->request('GET', '/profile');
        self::assertResponseIsSuccessful();
        $this->client->submitForm('Enregistrer', [
            'profile[age]' => 30,
            'profile[phoneNumber]' => '+250791234567',
        ]);
        self::assertResponseIsSuccessful();
        self::assertSelectorNotExists('.alert-info');

        $reloaded = $this->reloadUser($user);
        self::assertSame(30, $reloaded->getAge());
        self::assertSame('+250791234567', $reloaded->getPhoneNumber());
    }

    public function testTotpCodeCannotBeReusedAndCheckEndpointIsRateLimited(): void
    {
        $user = $this->createUser('security@example.com');
        $twoFactorService = static::getContainer()->get(TwoFactorService::class);
        $secret = $twoFactorService->generateSecret();
        $twoFactorService->enableForUser($user, $secret);

        $this->client->followRedirects();
        $this->submitLogin('security@example.com', 'password123');
        self::assertRouteSame('2fa_login');

        $validCode = $this->generateCurrentTotpCode($this->reloadUser($user), $secret);
        $this->client->submitForm('Vérifier', [
            '_auth_code' => $validCode,
        ]);
        self::assertRouteSame('app_user_show');

        // Reuse same TOTP code on immediate re-login -> rejected.
        $this->client->request('GET', '/logout');
        $this->submitLogin('security@example.com', 'password123');
        self::assertRouteSame('2fa_login');

        $this->client->submitForm('Vérifier', [
            '_auth_code' => $validCode,
        ]);
        self::assertRouteSame('2fa_login');
        self::assertSelectorExists('.alert-danger');

        // Remaining 4 wrong attempts (5 total failures) then 6th triggers rate limiter message.
        for ($i = 0; $i < 4; ++$i) {
            $this->client->submitForm('Vérifier', [
                '_auth_code' => '000000',
            ]);
            self::assertRouteSame('2fa_login');
        }

        $this->client->submitForm('Vérifier', [
            '_auth_code' => '000000',
        ]);
        self::assertRouteSame('2fa_login');
        self::assertSelectorTextContains('.alert-danger', 'Trop de tentatives 2FA');
    }

    public function testBackupCodeWorksOnceAndAdminResetForcesReconfiguration(): void
    {
        $targetUser = $this->createUser('target@example.com');
        $admin = $this->createUser('admin@example.com', ['ROLE_ADMIN']);

        $twoFactorService = static::getContainer()->get(TwoFactorService::class);
        $targetSecret = $twoFactorService->generateSecret();
        $backupCodes = $twoFactorService->enableForUser($targetUser, $targetSecret);

        $adminSecret = $twoFactorService->generateSecret();
        $twoFactorService->enableForUser($admin, $adminSecret);

        // Target uses backup code #0 once, then cannot reuse it.
        $this->client->followRedirects();
        $this->submitLogin('target@example.com', 'password123');
        $this->client->submitForm('Vérifier', [
            '_auth_code' => $backupCodes[0],
        ]);
        self::assertRouteSame('app_user_show');
        self::assertSame(7, $this->reloadUser($targetUser)->getRemainingBackupCodesCount());

        $this->client->request('GET', '/logout');

        // Admin logs in with 2FA and resets target user's 2FA.
        $this->submitLogin('admin@example.com', 'password123');
        $this->client->submitForm('Vérifier', [
            '_auth_code' => $this->generateCurrentTotpCode($this->reloadUser($admin), $adminSecret),
        ]);
        self::assertRouteSame('app_user_index');

        $crawler = $this->client->request('GET', '/user/'.$targetUser->getId());
        $resetForm = $crawler->filter('form[action="/user/'.$targetUser->getId().'/reset-2fa"]')->form();
        $this->client->submit($resetForm);
        self::assertSelectorTextContains('.alert-success', 'réinitialisée');

        // Target user logging in after admin reset is forced to /2fa/setup.
        $this->client->request('GET', '/logout');
        $this->submitLogin('target@example.com', 'password123');
        self::assertRouteSame('app_2fa_setup');
    }

    public function testEncryptedSecretIsNotDoubleEncryptedOnReloadAndResave(): void
    {
        $user = $this->createUser('encrypt@example.com');
        $twoFactorService = static::getContainer()->get(TwoFactorService::class);
        $plainSecret = $twoFactorService->generateSecret();
        $twoFactorService->enableForUser($user, $plainSecret);

        $rawSecretBefore = $this->manager->getConnection()->fetchOne(
            'SELECT google_authenticator_secret FROM user WHERE id = ?',
            [$user->getId()],
        );
        self::assertIsString($rawSecretBefore);
        self::assertStringStartsWith('enc:v1:', $rawSecretBefore);

        // Reload entity (triggers postLoad decryption), modify another field, and flush again.
        $reloaded = $this->reloadUser($user);
        self::assertSame($plainSecret, $reloaded->getGoogleAuthenticatorSecret());

        $reloaded->setAge(35);
        $this->manager->flush();

        // Raw DB value must remain single-encrypted and decrypt back to the exact original secret.
        $rawSecretAfter = $this->manager->getConnection()->fetchOne(
            'SELECT google_authenticator_secret FROM user WHERE id = ?',
            [$user->getId()],
        );
        self::assertSame($rawSecretBefore, $rawSecretAfter);

        /** @var TotpSecretEncryptor $encryptor */
        $encryptor = static::getContainer()->get(TotpSecretEncryptor::class);
        self::assertSame($plainSecret, $encryptor->decrypt($rawSecretAfter));

        $reloadedAgain = $this->reloadUser($user);
        self::assertSame($plainSecret, $reloadedAgain->getGoogleAuthenticatorSecret());
        self::assertTrue(
            $twoFactorService->verifyCode(
                $reloadedAgain,
                $plainSecret,
                $this->generateCurrentTotpCode($reloadedAgain, $plainSecret),
            ),
        );
    }

    /**
     * @param list<string> $roles
     */
    private function createUser(string $email, array $roles = ['ROLE_USER']): User
    {
        $user = new User();
        $user->setEmail($email);
        $user->setRoles($roles);
        $user->setEnabled(true);
        $user->setPassword($this->passwordHasher->hashPassword($user, 'password123'));

        $this->manager->persist($user);
        $this->manager->flush();

        return $user;
    }

    private function submitLogin(string $email, string $password): void
    {
        $crawler = $this->client->request('GET', '/login');
        $form = $crawler->selectButton('Se connecter')->form([
            'email' => $email,
            'password' => $password,
        ]);
        $this->client->submit($form);
    }

    private function reloadUser(User $user): User
    {
        $this->manager->clear();

        /** @var User $reloaded */
        $reloaded = $this->manager->getRepository(User::class)->find($user->getId());

        return $reloaded;
    }

    private function generateCurrentTotpCode(User $user, string $secret): string
    {
        $previewUser = clone $user;
        $previewUser->setGoogleAuthenticatorSecret($secret);

        /** @var GoogleTotpFactory $totpFactory */
        $totpFactory = static::getContainer()->get('scheb_two_factor.security.google_totp_factory');

        return $totpFactory->createTotpForUser($previewUser)->now();
    }
}
