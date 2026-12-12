<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';
require __DIR__ . '/includes/layout.php';

$me = require_login();

if (is_post()) {
    csrf_check();
    if (!can('notify.run')) { http_response_code(403); exit('Forbidden'); }
    $r = run_expiry_notifications();
    audit('notify.manual_run', '', "Notices created: {$r['sent']}, e-mailed: {$r['emailed']}");
    flash('success', "Expiry check complete: {$r['sent']} new notice(s), {$r['emailed']} e-mailed.");
    redirect('policy.php');
}

$lastRun = q("SELECT v FROM iam_settings WHERE k = 'expiry_last_run'")->fetchColumn();
$rules = [
    ['1a', 'Minimum length', PW_MIN_LENGTH . ' characters; ' . PW_MIN_LENGTH_PRIVILEGED . ' for administrator / root (privileged) accounts'],
    ['1b–e', 'Complexity', 'Any ' . PW_REQUIRED_CLASSES . ' of 4: upper-case [A–Z], lower-case [a–z], number [0–9], special [' . implode(' ', str_split(PW_SPECIAL_CHARS)) . ']'],
    ['2', 'Forbidden content', 'First name, last name, user ID, domain name (' . implode(', ', PW_FORBIDDEN_WORDS) . '), common passwords (e.g. qwerty@1234)'],
    ['2', 'Sequences', PW_SEQUENCE_LENGTH . ' or more consecutive letters or numbers (e.g. 123, abc' . (PW_BLOCK_DESCENDING_SEQ ? ', also 321, cba' : '') . ')'],
    ['3', 'Password history', 'Last ' . PW_HISTORY_COUNT . ' passwords cannot be reused'],
    ['4', 'Minimum password age', PW_MIN_AGE_DAYS . ' day (does not apply to a forced change after reset/expiry)'],
    ['5–6', 'Maximum password age', PW_MAX_AGE_DAYS . ' days; ' . PW_MAX_AGE_DAYS_PRIVILEGED . ' days for privileged accounts. "Never expire" is not available.'],
    ['7', 'Expiry notification', PW_NOTIFY_DAYS_BEFORE . ' days before expiry and every day thereafter until changed' . (MAIL_ENABLED ? ' (in-app and e-mail)' : ' (in-app; e-mail disabled in config)')],
    ['8', 'Lockout threshold', LOCKOUT_THRESHOLD . ' invalid logon attempts'],
    ['9', 'Lockout duration', LOCKOUT_DURATION_MIN . ' minutes (an administrator can unlock earlier)'],
    ['—', 'Logon captcha', CAPTCHA_LENGTH . '-character image code, single use, valid ' . (CAPTCHA_TTL_SEC / 60) . ' minutes'],
    ['—', 'Session timeout', SESSION_IDLE_TIMEOUT_MIN . ' minutes of inactivity'],
];

page_header('Password policy');
?>
<div class="card">
  <h1>Password &amp; account policy</h1>
  <table class="table">
    <thead><tr><th>Clause</th><th>Control</th><th>Enforced setting</th></tr></thead>
    <tbody>
    <?php foreach ($rules as [$c, $k, $v]): ?>
      <tr><td><?= e($c) ?></td><td><strong><?= e($k) ?></strong></td><td><?= e($v) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <p class="muted small">Settings are defined in <code>includes/config.php</code>.</p>
</div>

<?php if (can('notify.run')): ?>
<div class="card">
  <h2>Expiry notifications</h2>
  <p>The expiry check runs automatically once a day (on the first page view of the day, or from the scheduled task <code>cron/notify_expiry.php</code>). Last run: <strong><?= e(fmt_dt($lastRun ?: null)) ?></strong>.</p>
  <form method="post"><?= csrf_field() ?><button class="btn primary">Run expiry check now</button></form>
</div>
<?php endif; ?>
<?php page_footer();
