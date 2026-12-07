<?php
declare(strict_types=1);

namespace AptSentinel\Controllers;

use AptSentinel\Config\Database;
use AptSentinel\Middleware\AuthMiddleware;
use AptSentinel\Models\AdminRepository;

final class ApiController
{
    public function health(): void
    {
        header('Content-Type: application/json');
        try {
            $pdo = Database::connection();
            $pdo->query('SELECT 1');
            echo json_encode([
                'status' => 'ok',
                'service' => 'apt-sentinel-php-admin',
                'phpVersion' => PHP_VERSION,
                'database' => 'connected',
            ]);
        } catch (\Throwable $e) {
            http_response_code(500);
            echo json_encode([
                'status' => 'error',
                'service' => 'apt-sentinel-php-admin',
                'message' => $e->getMessage(),
            ]);
        }
    }

    public function users(): void
    {
        AuthMiddleware::requireAdmin();
        header('Content-Type: application/json');
        $repo = new AdminRepository(Database::connection());
        echo json_encode(['users' => $repo->listUsers()]);
    }

    public function auditLogs(): void
    {
        AuthMiddleware::requireAdmin();
        header('Content-Type: application/json');
        $limit = isset($_GET['limit']) ? (int) $_GET['limit'] : 100;
        $search = isset($_GET['q']) ? trim((string) $_GET['q']) : '';
        $repo = new AdminRepository(Database::connection());
        echo json_encode(['auditLogs' => $repo->listAuditLogs($limit, $search)]);
    }

    public function reports(): void
    {
        AuthMiddleware::requireAdmin();
        header('Content-Type: application/json');
        $repo = new AdminRepository(Database::connection());
        echo json_encode(['reports' => $repo->listReports(50)]);
    }
}
