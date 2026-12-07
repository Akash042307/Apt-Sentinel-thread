<?php
declare(strict_types=1);

namespace AptSentinel\Models;

use PDO;

final class AdminRepository
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public function findUserForAdminLogin(string $identifier): ?array
    {
        $sql = <<<SQL
SELECT u.id, u.username, u.email, u.full_name, u.password_hash, u.is_active,
       r.id AS role_id, r.name AS role_name
FROM users u
JOIN roles r ON r.id = u.role_id
WHERE LOWER(u.email) = LOWER(:id1) OR u.username = :id2
LIMIT 1
SQL;
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([':id1' => $identifier, ':id2' => $identifier]);
        $row = $stmt->fetch();
        return $row ?: null;
    }

    public function listUsers(): array
    {
        $sql = <<<SQL
SELECT u.id, u.username, u.email, u.full_name, u.department, u.is_active,
       u.failed_login_attempts, u.last_login_at, u.created_at,
       r.id AS role_id, r.name AS role_name
FROM users u
JOIN roles r ON r.id = u.role_id
ORDER BY u.id ASC
SQL;
        return $this->pdo->query($sql)->fetchAll();
    }

    public function listRoles(): array
    {
        return $this->pdo->query('SELECT id, name, description, permissions FROM roles ORDER BY id ASC')->fetchAll();
    }

    public function updateUserRole(int $userId, int $roleId, int $actorId, string $actorName, string $actorRole): void
    {
        $roleStmt = $this->pdo->prepare('SELECT name FROM roles WHERE id = :rid');
        $roleStmt->execute([':rid' => $roleId]);
        $role = $roleStmt->fetch();
        if (!$role) {
            throw new \InvalidArgumentException('Invalid role ID.');
        }

        $upd = $this->pdo->prepare('UPDATE users SET role_id = :rid, updated_at = NOW() WHERE id = :uid');
        $upd->execute([':rid' => $roleId, ':uid' => $userId]);

        $this->recordAudit(
            $actorId,
            $actorName,
            $actorRole,
            'PHP_ADMIN_ROLE_UPDATED',
            'user',
            (string) $userId,
            sprintf('Updated user #%d role to %s via PHP Admin Portal.', $userId, $role['name'])
        );
    }

    public function updateUserStatus(int $userId, bool $isActive, int $actorId, string $actorName, string $actorRole): void
    {
        $upd = $this->pdo->prepare(
            'UPDATE users SET is_active = :active, failed_login_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE id = :uid'
        );
        $upd->bindValue(':active', $isActive, PDO::PARAM_BOOL);
        $upd->bindValue(':uid', $userId, PDO::PARAM_INT);
        $upd->execute();

        $this->recordAudit(
            $actorId,
            $actorName,
            $actorRole,
            'PHP_ADMIN_STATUS_UPDATED',
            'user',
            (string) $userId,
            sprintf('Set user #%d active=%s via PHP Admin Portal.', $userId, $isActive ? 'true' : 'false')
        );
    }

    public function listAuditLogs(int $limit = 100, string $search = ''): array
    {
        $cap = max(1, min(300, $limit));
        if ($search !== '') {
            $sql = <<<SQL
SELECT id, actor_name, actor_role, action, target_type, target_id, details, ip_address, created_at
FROM audit_logs
WHERE action ILIKE :q1 OR actor_name ILIKE :q2 OR details ILIKE :q3
ORDER BY created_at DESC
LIMIT :lim
SQL;
            $stmt = $this->pdo->prepare($sql);
            $like = '%' . $search . '%';
            $stmt->bindValue(':q1', $like);
            $stmt->bindValue(':q2', $like);
            $stmt->bindValue(':q3', $like);
            $stmt->bindValue(':lim', $cap, PDO::PARAM_INT);
            $stmt->execute();
            return $stmt->fetchAll();
        }

        $stmt = $this->pdo->prepare(
            'SELECT id, actor_name, actor_role, action, target_type, target_id, details, ip_address, created_at FROM audit_logs ORDER BY created_at DESC LIMIT :lim'
        );
        $stmt->bindValue(':lim', $cap, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    public function listReports(int $limit = 50): array
    {
        $cap = max(1, min(200, $limit));
        $stmt = $this->pdo->prepare(
            'SELECT id, report_uid, title, cadence, severity, status, summary, ai_generated, created_at FROM incident_reports ORDER BY created_at DESC LIMIT :lim'
        );
        $stmt->bindValue(':lim', $cap, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    public function recordAudit(
        ?int $actorId,
        string $actorName,
        string $actorRole,
        string $action,
        string $targetType,
        string $targetId,
        string $details
    ): void {
        $stmt = $this->pdo->prepare(
            'INSERT INTO audit_logs (actor_user_id, actor_name, actor_role, action, target_type, target_id, details, ip_address, created_at, updated_at)
             VALUES (:uid, :aname, :arole, :act, :ttype, :tid, :det, :ip, NOW(), NOW())'
        );
        $stmt->execute([
            ':uid' => $actorId,
            ':aname' => substr($actorName, 0, 120),
            ':arole' => substr($actorRole, 0, 64),
            ':act' => substr($action, 0, 128),
            ':ttype' => substr($targetType, 0, 64),
            ':tid' => substr($targetId, 0, 128),
            ':det' => $details,
            ':ip' => $_SERVER['REMOTE_ADDR'] ?? null,
        ]);
    }
}
