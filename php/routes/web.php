<?php
declare(strict_types=1);

use AptSentinel\Controllers\AdminController;
use AptSentinel\Controllers\ApiController;

$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

$api = new ApiController();
$admin = new AdminController();

switch ($uriPath) {
    case '/api/health':
        $api->health();
        break;
    case '/api/users':
        $api->users();
        break;
    case '/api/audit-logs':
        $api->auditLogs();
        break;
    case '/api/reports':
        $api->reports();
        break;
    default:
        $admin->handleRequest();
        break;
}
