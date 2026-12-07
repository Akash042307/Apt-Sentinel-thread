<?php
declare(strict_types=1);

namespace AptSentinel\Middleware;

final class AuthMiddleware
{
    public static function currentAdmin(): ?array
    {
        $admin = $_SESSION['php_admin_user'] ?? null;
        if (!is_array($admin) || empty($admin['id'])) {
            return null;
        }
        return $admin;
    }

    public static function requireAdmin(): array
    {
        $admin = self::currentAdmin();
        if ($admin === null) {
            http_response_code(401);
            header('Content-Type: application/json');
            echo json_encode(['error' => 'Admin session authentication required.']);
            exit;
        }
        return $admin;
    }
}
