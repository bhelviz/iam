<?php
declare(strict_types=1);
require __DIR__ . '/includes/bootstrap.php';

if (is_post()) {
    csrf_check();
    if (current_user()) {
        audit('logout');
    }
    logout_session();
    session_start();
    flash('success', 'You have been logged out.');
}
redirect('login.php');
