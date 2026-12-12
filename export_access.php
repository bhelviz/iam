<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';

$me = require_perm('users.view');
audit('report.exported', 'access report');

$rows = q(
    "SELECT u.username, u.first_name, u.last_name, u.email, u.department, u.status, u.last_login_at, u.password_changed_at,
            'System' AS scope, '' AS app, r.name AS role, ur.assigned_at
       FROM iam_users u JOIN iam_user_roles ur ON ur.user_id = u.id JOIN iam_roles r ON r.id = ur.role_id
     UNION ALL
     SELECT u.username, u.first_name, u.last_name, u.email, u.department, u.status, u.last_login_at, u.password_changed_at,
            'Application', a.code, ar.name, uar.assigned_at
       FROM iam_users u JOIN iam_user_app_roles uar ON uar.user_id = u.id
       JOIN iam_app_roles ar ON ar.id = uar.app_role_id JOIN iam_applications a ON a.id = ar.application_id
     ORDER BY username, scope DESC, app, role"
)->fetchAll();

header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="iam_access_report_' . date('Ymd_His') . '.csv"');
$out = fopen('php://output', 'w');
fputcsv($out, ['User ID', 'First name', 'Last name', 'E-mail', 'Department', 'Status', 'Last logon', 'Password changed', 'Scope', 'Application', 'Role', 'Granted']);
foreach ($rows as $r) {
    // neutralise spreadsheet formula injection
    $r = array_map(fn($v) => is_string($v) && $v !== '' && strpbrk($v[0], '=+-@') !== false ? "'" . $v : $v, $r);
    fputcsv($out, array_values($r));
}
fclose($out);
