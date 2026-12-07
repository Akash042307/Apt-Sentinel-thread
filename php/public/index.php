<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../src/Middleware/CsrfMiddleware.php';
require_once __DIR__ . '/../src/Middleware/AuthMiddleware.php';
require_once __DIR__ . '/../src/Models/AdminRepository.php';
require_once __DIR__ . '/../src/Controllers/ApiController.php';
require_once __DIR__ . '/../src/Controllers/AdminController.php';

use AptSentinel\Config\Security;

Security::sendSecurityHeaders();
Security::startSecureSession();

require __DIR__ . '/../routes/web.php';
