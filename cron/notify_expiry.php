<?php
/**
 * Daily password-expiry notifier (policy item 7).
 *
 * Schedule with Windows Task Scheduler, e.g. daily at 08:00:
 *   schtasks /Create /SC DAILY /ST 08:00 /TN "IAM password expiry" ^
 *     /TR "C:\xampp\php\php.exe C:\xampp\htdocs\iam\cron\notify_expiry.php"
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only');
}
require __DIR__ . '/../includes/bootstrap.php';

$r = run_expiry_notifications();
echo date('Y-m-d H:i:s') . " expiry notices created: {$r['sent']}, e-mailed: {$r['emailed']}\n";
