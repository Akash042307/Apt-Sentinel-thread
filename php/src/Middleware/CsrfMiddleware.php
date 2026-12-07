<?php
declare(strict_types=1);

namespace AptSentinel\Middleware;

final class CsrfMiddleware
{
    public static function token(): string
    {
        if (empty($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }
        return (string) $_SESSION['csrf_token'];
    }

    public static function verifyOrFail(?string $submittedToken): void
    {
        $expected = $_SESSION['csrf_token'] ?? '';
        if ($expected === '' || $submittedToken === null || !hash_equals($expected, $submittedToken)) {
            http_response_code(403);
            exit('CSRF validation failed. Please refresh the page and retry.');
        }
    }
}
