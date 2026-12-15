<?php

namespace App\Controller;

use App\Entity\User;
use App\Form\TwoFactorResumeType;
use App\Form\TwoFactorSetupType;
use App\Repository\UserRepository;
use App\Security\AttemptRateLimiter;
use App\Security\TwoFactorService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[Route('/2fa')]
final class TwoFactorController extends AbstractController
{
    public const string SESSION_REGISTRATION_USER_ID = 'registration_2fa_user_id';
    private const string SESSION_PENDING_SECRET = '2fa_pending_secret';
    private const string SESSION_BACKUP_CODES = '2fa_just_generated_backup_codes';
    private const string SESSION_REGISTRATION_DONE_EMAIL = '2fa_registration_completed_email';

    public function __construct(
        private readonly TwoFactorService $twoFactorService,
        private readonly AttemptRateLimiter $rateLimiter,
        #[Autowire(service: 'limiter.two_factor_resume_ip')]
        private readonly RateLimiterFactory $resumeIpLimiter,
        #[Autowire(service: 'limiter.two_factor_resume_email')]
        private readonly RateLimiterFactory $resumeEmailLimiter,
    ) {
    }

    #[Route('/register-setup', name: 'app_2fa_register_setup', methods: ['GET', 'POST'])]
    public function registerSetup(Request $request, UserRepository $userRepository): Response
    {
        $session = $request->getSession();
        $completedEmail = $session->get(self::SESSION_REGISTRATION_DONE_EMAIL);
        $backupCodes = $this->consumeBackupCodesFromSession($request);

        if (\is_string($completedEmail) && $backupCodes !== []) {
            $session->remove(self::SESSION_REGISTRATION_DONE_EMAIL);

            return $this->render('two_factor/register_setup.html.twig', [
                'activated' => true,
                'email' => $completedEmail,
                'qrCodeDataUri' => null,
                'secret' => null,
                'setupForm' => null,
                'backupCodes' => $backupCodes,
            ]);
        }

        $userId = $session->get(self::SESSION_REGISTRATION_USER_ID);
        if (!\is_int($userId)) {
            $this->addFlash('warning', 'Aucune inscription en attente de 2FA. Identifiez-vous pour reprendre.');

            return $this->redirectToRoute('app_2fa_resume');
        }

        $user = $userRepository->find($userId);
        if (!$user instanceof User || !$user->isTwoFactorPending() || $user->isEnabled()) {
            $session->remove(self::SESSION_REGISTRATION_USER_ID);

            return $this->redirectToRoute('app_login');
        }

        $result = $this->handlePendingSetup($request, $user);
        if (true === $result['activated']) {
            $session->remove(self::SESSION_REGISTRATION_USER_ID);
            $session->set(self::SESSION_REGISTRATION_DONE_EMAIL, $user->getEmail());
            $this->addFlash('success', 'Compte activé et double authentification configurée.');

            return $this->redirectToRoute('app_2fa_register_setup');
        }

        return $this->render('two_factor/register_setup.html.twig', [
            'activated' => false,
            'email' => $user->getEmail(),
            'qrCodeDataUri' => $result['qrCodeDataUri'],
            'secret' => $result['secret'],
            'setupForm' => $result['form'],
            'backupCodes' => [],
        ]);
    }

    #[Route('/resume', name: 'app_2fa_resume', methods: ['GET', 'POST'])]
    public function resume(
        Request $request,
        UserRepository $userRepository,
        UserPasswordHasherInterface $passwordHasher,
    ): Response {
        if ($this->getUser()) {
            return $this->redirectToRoute('app_user_index');
        }

        $form = $this->createForm(TwoFactorResumeType::class);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            $email = (string) $form->get('email')->getData();
            $password = (string) $form->get('password')->getData();

            if (!$this->rateLimiter->isAllowed($this->resumeIpLimiter, $this->resumeEmailLimiter, $request, $email)) {
                $this->addFlash('danger', 'Trop de tentatives. Veuillez réessayer dans quelques minutes.');

                return $this->render('two_factor/resume.html.twig', [
                    'resumeForm' => $form,
                ], new Response(status: Response::HTTP_TOO_MANY_REQUESTS));
            }

            $user = $userRepository->findOneBy(['email' => $email]);
            if (!$user instanceof User || !$passwordHasher->isPasswordValid($user, $password)) {
                $this->rateLimiter->consumeFailure($this->resumeIpLimiter, $this->resumeEmailLimiter, $request, $email);
                $this->addFlash('danger', 'Identifiants invalides.');

                return $this->render('two_factor/resume.html.twig', [
                    'resumeForm' => $form,
                ], new Response(status: Response::HTTP_UNPROCESSABLE_ENTITY));
            }

            $this->rateLimiter->reset($this->resumeIpLimiter, $this->resumeEmailLimiter, $request, $email);

            if ($user->isTwoFactorPending() && !$user->isEnabled()) {
                $request->getSession()->set(self::SESSION_REGISTRATION_USER_ID, $user->getId());
                $request->getSession()->remove(self::SESSION_PENDING_SECRET);

                return $this->redirectToRoute('app_2fa_register_setup');
            }

            $this->addFlash('info', 'Ce compte n’est pas en attente d’activation. Connectez-vous normalement.');

            return $this->redirectToRoute('app_login');
        }

        return $this->render('two_factor/resume.html.twig', [
            'resumeForm' => $form,
        ]);
    }

    #[Route('/setup', name: 'app_2fa_setup', methods: ['GET', 'POST'])]
    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function setup(Request $request): Response
    {
        $user = $this->getAuthenticatedUser();
        $session = $request->getSession();
        $backupCodes = $this->consumeBackupCodesFromSession($request);

        if ($user->isGoogleAuthenticatorEnabled()) {
            $session->remove(self::SESSION_PENDING_SECRET);

            return $this->render('two_factor/setup.html.twig', [
                'isEnabled' => true,
                'qrCodeDataUri' => null,
                'secret' => null,
                'setupForm' => null,
                'backupCodes' => $backupCodes,
                'remainingBackupCodesCount' => $user->getRemainingBackupCodesCount(),
            ]);
        }

        $result = $this->handlePendingSetup($request, $user);
        if (true === $result['activated']) {
            $this->addFlash('success', 'La double authentification (2FA) a été activée.');

            return $this->redirectToRoute('app_2fa_setup');
        }

        return $this->render('two_factor/setup.html.twig', [
            'isEnabled' => false,
            'qrCodeDataUri' => $result['qrCodeDataUri'],
            'secret' => $result['secret'],
            'setupForm' => $result['form'],
            'backupCodes' => [],
            'remainingBackupCodesCount' => 0,
        ]);
    }

    #[Route('/backup-codes', name: 'app_2fa_backup_codes', methods: ['POST'])]
    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function regenerateBackupCodes(Request $request): Response
    {
        $user = $this->getAuthenticatedUser();

        if (!$user->isGoogleAuthenticatorEnabled()) {
            $this->addFlash('warning', 'Configurez d’abord votre double authentification.');

            return $this->redirectToRoute('app_2fa_setup');
        }

        if ($this->isCsrfTokenValid('regenerate_backup_codes', $request->getPayload()->getString('_token'))) {
            $codes = $this->twoFactorService->regenerateBackupCodes($user);
            $request->getSession()->set(self::SESSION_BACKUP_CODES, $codes);
            $this->addFlash('success', 'De nouveaux codes de secours ont été générés.');
        }

        return $this->redirectToRoute('app_2fa_setup');
    }

    /**
     * @return array{activated: bool, qrCodeDataUri: string, secret: string, form: FormInterface}
     */
    private function handlePendingSetup(Request $request, User $user): array
    {
        $session = $request->getSession();
        $pendingSecret = $session->get(self::SESSION_PENDING_SECRET);
        if (!\is_string($pendingSecret) || '' === $pendingSecret) {
            $pendingSecret = $this->twoFactorService->generateSecret();
            $session->set(self::SESSION_PENDING_SECRET, $pendingSecret);
        }

        $form = $this->createForm(TwoFactorSetupType::class);
        $form->handleRequest($request);

        if ($form->isSubmitted() && $form->isValid()) {
            $code = (string) $form->get('code')->getData();

            if ($this->twoFactorService->verifyCode($user, $pendingSecret, $code)) {
                $generatedCodes = $this->twoFactorService->enableForUser($user, $pendingSecret);
                $session->remove(self::SESSION_PENDING_SECRET);
                $session->set(self::SESSION_BACKUP_CODES, $generatedCodes);

                return [
                    'activated' => true,
                    'qrCodeDataUri' => '',
                    'secret' => '',
                    'form' => $form,
                ];
            }

            $form->get('code')->addError(
                new FormError('Code invalide. Vérifiez l’heure de votre téléphone et réessayez.'),
            );
        }

        return [
            'activated' => false,
            'qrCodeDataUri' => $this->twoFactorService->buildQrCodeDataUri($user, $pendingSecret),
            'secret' => $pendingSecret,
            'form' => $form,
        ];
    }

    /**
     * @return list<string>
     */
    private function consumeBackupCodesFromSession(Request $request): array
    {
        $session = $request->getSession();
        $backupCodes = $session->get(self::SESSION_BACKUP_CODES, []);
        if ($backupCodes !== []) {
            $session->remove(self::SESSION_BACKUP_CODES);
        }

        return \is_array($backupCodes) ? $backupCodes : [];
    }

    private function getAuthenticatedUser(): User
    {
        $user = $this->getUser();
        if (!$user instanceof User) {
            throw $this->createAccessDeniedException('Utilisateur non valide.');
        }

        return $user;
    }
}
