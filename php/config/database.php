<?php
declare(strict_types=1);

namespace AptSentinel\Config;

use PDO;
use PDOException;
use RuntimeException;

final class Database
{
    private static ?PDO $instance = null;

    public static function connection(): PDO
    {
        if (self::$instance !== null) {
            return self::$instance;
        }

        $databaseUrl = getenv('DATABASE_URL') ?: '';
        if ($databaseUrl !== '' && str_starts_with($databaseUrl, 'postgresql')) {
            $normalized = preg_replace('/^postgresql\+[^:]+:\/\//', 'postgresql://', $databaseUrl);
            $parts = parse_url($normalized ?: $databaseUrl);
            if ($parts === false) {
                throw new RuntimeException('Invalid DATABASE_URL configuration.');
            }
            $host = $parts['host'] ?? 'postgres';
            $port = (string) ($parts['port'] ?? 5432);
            $dbName = ltrim($parts['path'] ?? '/apt_sentinel', '/');
            $user = urldecode($parts['user'] ?? '');
            $pass = urldecode($parts['pass'] ?? '');
        } else {
            $host = getenv('DB_HOST') ?: 'postgres';
            $port = getenv('DB_PORT') ?: '5432';
            $dbName = getenv('DB_NAME') ?: 'apt_sentinel';
            $user = getenv('DB_USER') ?: '';
            $pass = getenv('DB_PASSWORD') ?: '';
        }

        if ($user === '' || $pass === '') {
            throw new RuntimeException('Database credentials (DB_USER/DB_PASSWORD or DATABASE_URL) must be set via environment variables.');
        }

        $dsn = sprintf('pgsql:host=%s;port=%s;dbname=%s', $host, $port, $dbName);

        try {
            self::$instance = new PDO($dsn, $user, $pass, [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ]);
        } catch (PDOException $e) {
            throw new RuntimeException('Failed to connect to PostgreSQL: ' . $e->getMessage(), 0, $e);
        }

        return self::$instance;
    }
}
