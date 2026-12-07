<?php
declare(strict_types=1);

namespace AptSentinel\Controllers;

use AptSentinel\Config\Database;
use AptSentinel\Config\Security;
use AptSentinel\Middleware\AuthMiddleware;
use AptSentinel\Middleware\CsrfMiddleware;
use AptSentinel\Models\AdminRepository;

final class AdminController
{
    public function handleRequest(): void
    {
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        $action = $_POST['action'] ?? $_GET['action'] ?? 'dashboard';
        $error = null;
        $notice = null;

        try {
            $pdo = Database::connection();
            $repo = new AdminRepository($pdo);
        } catch (\Throwable $e) {
            $this->renderLayout(null, [], [], [], [], $e->getMessage(), null);
            return;
        }

        if ($method === 'POST') {
            CsrfMiddleware::verifyOrFail($_POST['csrf_token'] ?? null);

            if ($action === 'login') {
                $identifier = trim((string) ($_POST['identifier'] ?? ''));
                $password = (string) ($_POST['password'] ?? '');
                $user = $repo->findUserForAdminLogin($identifier);

                if (!$user || !$user['is_active'] || !password_verify($password, $user['password_hash'])) {
                    $error = 'Invalid credentials or inactive account.';
                } elseif (!in_array($user['role_name'], ['Super Administrator', 'Security Administrator'], true)) {
                    $error = 'Access denied. Only Super Administrator or Security Administrator roles may enter the PHP Admin Portal.';
                } else {
                    session_regenerate_id(true);
                    $_SESSION['php_admin_user'] = [
                        'id' => (int) $user['id'],
                        'username' => $user['username'],
                        'email' => $user['email'],
                        'full_name' => $user['full_name'],
                        'role_name' => $user['role_name'],
                    ];
                    $repo->recordAudit(
                        (int) $user['id'],
                        $user['full_name'],
                        $user['role_name'],
                        'PHP_ADMIN_LOGIN',
                        'session',
                        (string) $user['id'],
                        'Signed into PHP Admin Management Portal.'
                    );
                    header('Location: /');
                    exit;
                }
            } elseif ($action === 'logout') {
                $admin = AuthMiddleware::currentAdmin();
                if ($admin) {
                    $repo->recordAudit(
                        (int) $admin['id'],
                        $admin['full_name'],
                        $admin['role_name'],
                        'PHP_ADMIN_LOGOUT',
                        'session',
                        (string) $admin['id'],
                        'Signed out of PHP Admin Management Portal.'
                    );
                }
                $_SESSION = [];
                session_destroy();
                header('Location: /');
                exit;
            } elseif ($action === 'update_role') {
                $admin = AuthMiddleware::currentAdmin();
                if (!$admin || $admin['role_name'] !== 'Super Administrator') {
                    $error = 'Only Super Administrator can modify user roles.';
                } else {
                    $uid = (int) ($_POST['user_id'] ?? 0);
                    $rid = (int) ($_POST['role_id'] ?? 0);
                    $repo->updateUserRole($uid, $rid, (int) $admin['id'], $admin['full_name'], $admin['role_name']);
                    $notice = 'User role updated in shared PostgreSQL database.';
                }
            } elseif ($action === 'toggle_status') {
                $admin = AuthMiddleware::currentAdmin();
                if (!$admin) {
                    $error = 'Authentication required.';
                } else {
                    $uid = (int) ($_POST['user_id'] ?? 0);
                    $nextActive = ($_POST['next_active'] ?? '0') === '1';
                    if ($uid === (int) $admin['id'] && !$nextActive) {
                        $error = 'Cannot deactivate your own active administrator account.';
                    } else {
                        $repo->updateUserStatus($uid, $nextActive, (int) $admin['id'], $admin['full_name'], $admin['role_name']);
                        $notice = 'Account status updated in shared PostgreSQL database.';
                    }
                }
            }
        }

        $admin = AuthMiddleware::currentAdmin();
        if (!$admin) {
            $this->renderLayout(null, [], [], [], [], $error, $notice);
            return;
        }

        $search = trim((string) ($_GET['q'] ?? ''));
        $users = $repo->listUsers();
        $roles = $repo->listRoles();
        $auditLogs = $repo->listAuditLogs(80, $search);
        $reports = $repo->listReports(30);

        $this->renderLayout($admin, $users, $roles, $auditLogs, $reports, $error, $notice, $search);
    }

    private function renderLayout(
        ?array $admin,
        array $users,
        array $roles,
        array $auditLogs,
        array $reports,
        ?string $error,
        ?string $notice,
        string $search = ''
    ): void {
        $csrf = CsrfMiddleware::token();
        $e = static fn (?string $s): string => Security::escape($s);
        $reactUrl = Security::escape(getenv('APP_URL') ?: 'http://localhost:5173');
        ?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>APT Sentinel — PHP Admin Management Portal</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #040B06; color: #EBF5EE; }
    .container { max-width: 1280px; margin: 0 auto; padding: 24px; }
    .header { display: flex; justify-content: space-between; align-items: center; padding: 16px 24px; background: #06110A; border-bottom: 1px solid rgba(4,191,85,.25); }
    .brand { font-weight: 700; font-size: 18px; color: #fff; }
    .brand span { color: #04BF55; }
    .card { background: #09180F; border: 1px solid rgba(4,191,85,.25); border-radius: 8px; padding: 20px; margin-bottom: 20px; }
    .btn { background: #04A84B; color: #fff; border: 1px solid rgba(18,219,105,.6); padding: 7px 12px; border-radius: 6px; font-weight: 600; cursor: pointer; font-size: 12px; text-decoration: none; }
    .btn:hover { background: #05C257; }
    .btn-muted { background: #0D2215; color: #EBF5EE; border: 1px solid rgba(4,191,85,.3); }
    .btn-danger { background: rgba(255,82,82,.15); color: #FF8A8A; border: 1px solid rgba(255,82,82,.4); }
    input, select { background: #040B06; color: #fff; border: 1px solid rgba(4,191,85,.35); border-radius: 6px; padding: 8px 10px; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid rgba(4,191,85,.15); vertical-align: top; }
    th { color: #12DB69; font-weight: 600; text-transform: uppercase; font-size: 11px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }
    .badge-ok { background: rgba(4,191,85,.15); color: #12DB69; }
    .badge-off { background: rgba(255,82,82,.15); color: #FF8A8A; }
    .alert-err { background: rgba(255,82,82,.15); border: 1px solid rgba(255,82,82,.45); color: #FF8A8A; padding: 12px; border-radius: 6px; margin-bottom: 16px; font-size: 13px; }
    .alert-ok { background: rgba(4,191,85,.15); border: 1px solid rgba(4,191,85,.45); color: #12DB69; padding: 12px; border-radius: 6px; margin-bottom: 16px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand">APT <span>SENTINEL</span> · PHP Admin Portal (PHP <?= $e(PHP_VERSION) ?>)</div>
    <div style="display:flex; gap:10px; align-items:center;">
      <a class="btn btn-muted" href="<?= $reactUrl ?>">Return to SOC Dashboard</a>
      <?php if ($admin): ?>
        <span style="font-size:12px; color:#8EB89C;"><?= $e($admin['full_name']) ?> (<?= $e($admin['role_name']) ?>)</span>
        <form method="post" style="margin:0;">
          <input type="hidden" name="csrf_token" value="<?= $e($csrf) ?>" />
          <input type="hidden" name="action" value="logout" />
          <button class="btn btn-danger" type="submit">Sign Out</button>
        </form>
      <?php endif; ?>
    </div>
  </div>

  <div class="container">
    <?php if ($error): ?><div class="alert-err"><?= $e($error) ?></div><?php endif; ?>
    <?php if ($notice): ?><div class="alert-ok"><?= $e($notice) ?></div><?php endif; ?>

    <?php if (!$admin): ?>
      <div class="card" style="max-width:440px; margin:48px auto;">
        <h2 style="margin-top:0; font-size:18px;">Administrator Sign In</h2>
        <p style="font-size:12px; color:#8EB89C;">Authenticates directly against the shared PostgreSQL <code>users</code> table using Argon2id password verification.</p>
        <form method="post" style="display:flex; flex-direction:column; gap:12px;">
          <input type="hidden" name="csrf_token" value="<?= $e($csrf) ?>" />
          <input type="hidden" name="action" value="login" />
          <label style="font-size:12px;">Email or Username<br /><input name="identifier" required style="width:100%; box-sizing:border-box; margin-top:4px;" /></label>
          <label style="font-size:12px;">Password<br /><input type="password" name="password" required style="width:100%; box-sizing:border-box; margin-top:4px;" /></label>
          <button class="btn" type="submit">Sign In to Admin Portal</button>
        </form>
      </div>
    <?php else: ?>
      <div class="card">
        <h2 style="margin-top:0; font-size:16px;">User &amp; Role Management (Shared PostgreSQL RBAC)</h2>
        <table>
          <thead><tr><th>ID</th><th>User</th><th>Email</th><th>Role</th><th>Status</th><th>Failed Logins</th><th>Actions</th></tr></thead>
          <tbody>
            <?php foreach ($users as $u): ?>
              <tr>
                <td><?= (int) $u['id'] ?></td>
                <td><strong><?= $e($u['full_name']) ?></strong><br /><span style="color:#8EB89C;"><?= $e($u['username']) ?></span></td>
                <td><?= $e($u['email']) ?></td>
                <td>
                  <?php if ($admin['role_name'] === 'Super Administrator'): ?>
                    <form method="post" style="display:flex; gap:6px; align-items:center; margin:0;">
                      <input type="hidden" name="csrf_token" value="<?= $e($csrf) ?>" />
                      <input type="hidden" name="action" value="update_role" />
                      <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>" />
                      <select name="role_id">
                        <?php foreach ($roles as $r): ?>
                          <option value="<?= (int) $r['id'] ?>" <?= ((int) $r['id'] === (int) $u['role_id']) ? 'selected' : '' ?>>
                            <?= $e($r['name']) ?>
                          </option>
                        <?php endforeach; ?>
                      </select>
                      <button class="btn btn-muted" type="submit">Save</button>
                    </form>
                  <?php else: ?>
                    <?= $e($u['role_name']) ?>
                  <?php endif; ?>
                </td>
                <td>
                  <span class="badge <?= $u['is_active'] ? 'badge-ok' : 'badge-off' ?>">
                    <?= $u['is_active'] ? 'Active' : 'Disabled' ?>
                  </span>
                </td>
                <td><?= (int) $u['failed_login_attempts'] ?></td>
                <td>
                  <form method="post" style="margin:0;">
                    <input type="hidden" name="csrf_token" value="<?= $e($csrf) ?>" />
                    <input type="hidden" name="action" value="toggle_status" />
                    <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>" />
                    <input type="hidden" name="next_active" value="<?= $u['is_active'] ? '0' : '1' ?>" />
                    <button class="btn <?= $u['is_active'] ? 'btn-danger' : '' ?>" type="submit">
                      <?= $u['is_active'] ? 'Disable' : 'Activate' ?>
                    </button>
                  </form>
                </td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>

      <div class="card">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
          <h2 style="margin:0; font-size:16px;">Security Audit Logs</h2>
          <form method="get" style="display:flex; gap:8px; margin:0;">
            <input name="q" placeholder="Filter action, actor, details..." value="<?= $e($search) ?>" />
            <button class="btn btn-muted" type="submit">Filter</button>
          </form>
        </div>
        <table>
          <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
          <tbody>
            <?php foreach ($auditLogs as $log): ?>
              <tr>
                <td style="white-space:nowrap; color:#8EB89C;"><?= $e($log['created_at']) ?></td>
                <td><?= $e($log['actor_name']) ?><br /><span style="color:#12DB69;"><?= $e($log['actor_role']) ?></span></td>
                <td><code><?= $e($log['action']) ?></code></td>
                <td><?= $e($log['target_type']) ?>:<?= $e($log['target_id']) ?></td>
                <td><?= $e($log['details']) ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2 style="margin-top:0; font-size:16px;">Generated Security &amp; Incident Reports</h2>
        <table>
          <thead><tr><th>Report ID</th><th>Title</th><th>Cadence</th><th>Severity</th><th>Summary</th><th>Created</th></tr></thead>
          <tbody>
            <?php foreach ($reports as $rep): ?>
              <tr>
                <td><code><?= $e($rep['report_uid']) ?></code></td>
                <td><?= $e($rep['title']) ?></td>
                <td><?= $e($rep['cadence']) ?></td>
                <td><?= $e(strtoupper((string) $rep['severity'])) ?></td>
                <td><?= $e($rep['summary']) ?></td>
                <td style="white-space:nowrap; color:#8EB89C;"><?= $e($rep['created_at']) ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>
</body>
</html>
<?php
    }
}
