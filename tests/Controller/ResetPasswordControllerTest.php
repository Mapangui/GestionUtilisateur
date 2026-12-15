<?php

namespace App\Tests\Controller;

use App\Form\ChangePasswordFormType;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class ResetPasswordControllerTest extends WebTestCase
{
    public function testForgotPasswordRequestPageRenders(): void
    {
        $client = static::createClient();
        $client->request('GET', '/reset-password');

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('form[name="reset_password_request_form"]');
    }

    public function testCheckEmailPageRendersWithoutSessionToken(): void
    {
        $client = static::createClient();
        $client->request('GET', '/reset-password/check-email');

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('.alert-success', 'Si un compte correspondant');
    }

    public function testChangePasswordFormBuildsAndValidatesLength(): void
    {
        self::bootKernel();
        $form = static::getContainer()->get('form.factory')->create(ChangePasswordFormType::class, null, [
            'csrf_protection' => false,
        ]);

        $form->submit([
            'plainPassword' => [
                'first' => '123',
                'second' => '123',
            ],
        ]);

        self::assertFalse($form->isValid());
    }
}
