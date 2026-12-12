<?php
declare(strict_types=1);

/**
 * Policy item 7: notify users PW_NOTIFY_DAYS_BEFORE days before their password
 * expires and on every day after that until the password is changed.
 * One notice per user per day (enforced by a unique key). E-mailed when
 * MAIL_ENABLED is on; always stored for display in the application.
 *
 * Runs from cron/notify_expiry.php (Task Scheduler) and, as a fallback,
 * automatically once per day on the first authenticated page view.
 */
function run_expiry_notifications(): array
{
    $today = date('Y-m-d');
    $sent = 0;
    $emailed = 0;

    $users = q(
        "SELECT u.*, EXISTS(SELECT 1 FROM iam_user_roles ur JOIN iam_roles r ON r.id = ur.role_id
                             WHERE ur.user_id = u.id AND r.is_privileged = 1) AS privileged
           FROM iam_users u WHERE u.status = 'active'"
    )->fetchAll();

    foreach ($users as $u) {
        $priv = (bool)$u['privileged'];
        $days = password_days_left($u, $priv);
        if ($days > PW_NOTIFY_DAYS_BEFORE) {
            continue;
        }
        $expiresOn = date('d-M-Y', password_expires_at($u, $priv));
        $msg = $days > 0
            ? "Your password will expire in $days day" . ($days === 1 ? '' : 's') . " (on $expiresOn). Please change it before it expires."
            : "Your password expired on $expiresOn. You must change it at your next logon.";

        $st = q(
            'INSERT IGNORE INTO iam_notifications (user_id, type, message, notify_date, created_at) VALUES (?,?,?,?,?)',
            [$u['id'], 'password_expiry', $msg, $today, now()]
        );
        if ($st->rowCount() === 0) {
            continue; // already notified today
        }
        $sent++;
        $nid = (int)db()->lastInsertId();

        if (MAIL_ENABLED && filter_var($u['email'], FILTER_VALIDATE_EMAIL)) {
            $ok = @mail(
                $u['email'],
                APP_NAME . ': password expiry notice',
                "Dear {$u['first_name']},\r\n\r\n$msg\r\n\r\nUser ID: {$u['username']}\r\n",
                'From: ' . MAIL_FROM
            );
            if ($ok) {
                $emailed++;
                q('UPDATE iam_notifications SET emailed = 1 WHERE id = ?', [$nid]);
            }
        }
    }

    q("REPLACE INTO iam_settings (k, v) VALUES ('expiry_last_run', ?)", [now()]);
    q(
        'INSERT INTO iam_audit_log (user_id, username, action, target, details, ip, created_at) VALUES (NULL, ?, ?, ?, ?, ?, ?)',
        ['system', 'notify.expiry_run', '', "Notices created: $sent, e-mailed: $emailed", client_ip(), now()]
    );
    return ['sent' => $sent, 'emailed' => $emailed];
}

function run_daily_expiry_check(): void
{
    $last = q("SELECT v FROM iam_settings WHERE k = 'expiry_last_run'")->fetchColumn();
    if (!$last || substr($last, 0, 10) !== date('Y-m-d')) {
        run_expiry_notifications();
    }
}
