<?php
declare(strict_types=1);

/**
 * Password policy engine.
 *
 * validate_password_rules() covers the content rules (policy items 1 and 2).
 * check_password_history() covers item 3; min/max age (items 4-6) are handled
 * by password_min_age_ok() / password_max_age_days() / password_days_left().
 */

function password_min_length(bool $privileged): int
{
    return $privileged ? PW_MIN_LENGTH_PRIVILEGED : PW_MIN_LENGTH;
}

function password_max_age_days(bool $privileged): int
{
    return $privileged ? PW_MAX_AGE_DAYS_PRIVILEGED : PW_MAX_AGE_DAYS;
}

/** Content rules. $user needs first_name, last_name, username. Returns a list of errors. */
function validate_password_rules(string $pw, array $user, bool $privileged): array
{
    $errors = [];
    $len = mb_strlen($pw);
    $min = password_min_length($privileged);

    // 1a. Length
    if ($len < $min) {
        $errors[] = "Must be at least $min characters long" . ($privileged ? ' (privileged account)' : '') . '.';
    }
    if ($len > 64) {
        $errors[] = 'Must not be longer than 64 characters.';
    }

    // Only letters, digits and the approved special characters are allowed
    $specials = preg_quote(PW_SPECIAL_CHARS, '/');
    if (!preg_match('/^[A-Za-z0-9' . $specials . ']*$/', $pw)) {
        $errors[] = 'May only contain letters, digits and the special characters ' . implode(' ', str_split(PW_SPECIAL_CHARS)) . '.';
    }

    // 1b-1e. Any 3 of 4 character classes
    $classes = 0;
    $classes += preg_match('/[A-Z]/', $pw) ? 1 : 0;
    $classes += preg_match('/[a-z]/', $pw) ? 1 : 0;
    $classes += preg_match('/[0-9]/', $pw) ? 1 : 0;
    $classes += preg_match('/[' . $specials . ']/', $pw) ? 1 : 0;
    if ($classes < PW_REQUIRED_CLASSES) {
        $errors[] = 'Must contain at least ' . PW_REQUIRED_CLASSES . ' of: upper-case letter, lower-case letter, number, special character.';
    }

    $lower = strtolower($pw);

    // 2. Must not contain first/last name, username or domain name
    foreach (['first_name' => 'first name', 'last_name' => 'last name', 'username' => 'user ID'] as $field => $label) {
        foreach (preg_split('/[\s._-]+/', strtolower(trim((string)($user[$field] ?? '')))) as $part) {
            if (strlen($part) >= 3 && str_contains($lower, $part)) {
                $errors[] = "Must not contain your $label.";
                break;
            }
        }
    }
    foreach (PW_FORBIDDEN_WORDS as $w) {
        if (str_contains($lower, strtolower($w))) {
            $errors[] = 'Must not contain the domain name "' . $w . '".';
        }
    }

    // 2. Common passwords
    if (is_common_password($pw)) {
        $errors[] = 'Is a common or easily guessed password.';
    }

    // 2. Three or more consecutive letters or numbers (abc, 123)
    if ($seq = find_sequence($pw)) {
        $errors[] = 'Must not contain ' . PW_SEQUENCE_LENGTH . ' or more consecutive letters or numbers (found "' . $seq . '").';
    }

    return $errors;
}

function common_password_list(): array
{
    static $list = null;
    if ($list === null) {
        $list = [];
        foreach (file(__DIR__ . '/common_passwords.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
            $line = strtolower(trim($line));
            if ($line !== '' && $line[0] !== '#') {
                $list[$line] = true;
            }
        }
    }
    return $list;
}

/**
 * A password is "common" if it is on the list, if its letters alone form a
 * listed word (Qwerty@1234 -> qwerty), or if it contains a listed word of 5+ letters.
 */
function is_common_password(string $pw): bool
{
    $list  = common_password_list();
    $lower = strtolower($pw);
    if (isset($list[$lower])) {
        return true;
    }
    $letters = preg_replace('/[^a-z]/', '', $lower);
    if ($letters !== '' && isset($list[$letters])) {
        return true;
    }
    foreach ($list as $word => $_) {
        if (strlen($word) >= 5 && ctype_alpha($word) && str_contains($lower, $word)) {
            return true;
        }
    }
    return false;
}

/** Returns the first run of PW_SEQUENCE_LENGTH consecutive letters/digits, or null. */
function find_sequence(string $pw): ?string
{
    $s = strtolower($pw);
    $n = strlen($s);
    $k = PW_SEQUENCE_LENGTH;
    for ($i = 0; $i + $k <= $n; $i++) {
        $chunk = substr($s, $i, $k);
        $allDigits  = ctype_digit($chunk);
        $allLetters = ctype_alpha($chunk);
        if (!$allDigits && !$allLetters) {
            continue;
        }
        $asc = $desc = true;
        for ($j = 1; $j < $k; $j++) {
            $d = ord($chunk[$j]) - ord($chunk[$j - 1]);
            $asc  = $asc && $d === 1;
            $desc = $desc && $d === -1;
        }
        if ($asc || (PW_BLOCK_DESCENDING_SEQ && $desc)) {
            return substr($pw, $i, $k);
        }
    }
    return null;
}

/** 3. True when the password matches one of the last PW_HISTORY_COUNT passwords. */
function password_in_history(int $userId, string $pw): bool
{
    $hashes = q(
        'SELECT password_hash FROM iam_password_history WHERE user_id = ? ORDER BY id DESC LIMIT ' . (int)PW_HISTORY_COUNT,
        [$userId]
    )->fetchAll(PDO::FETCH_COLUMN);
    foreach ($hashes as $h) {
        if (password_verify($pw, $h)) {
            return true;
        }
    }
    return false;
}

/** 4. Minimum password age. Returns null when allowed, otherwise the time from which a change is allowed. */
function password_min_age_block(array $user): ?string
{
    if ((int)$user['must_change_password'] === 1) {
        return null; // forced change (first logon / reset / expired) is always allowed
    }
    $allowedFrom = strtotime($user['password_changed_at']) + PW_MIN_AGE_DAYS * 86400;
    return time() < $allowedFrom ? date('Y-m-d H:i:s', $allowedFrom) : null;
}

function password_expires_at(array $user, ?bool $privileged = null): int
{
    $privileged ??= user_is_privileged((int)$user['id']);
    return strtotime($user['password_changed_at']) + password_max_age_days($privileged) * 86400;
}

/** Whole days until expiry (0 or negative = expired). */
function password_days_left(array $user, ?bool $privileged = null): int
{
    $secs = password_expires_at($user, $privileged) - time();
    return $secs <= 0 ? (int)floor($secs / 86400) : (int)ceil($secs / 86400);
}

/**
 * Stores a new password. $forceChange = true for admin resets / new accounts
 * (user must change at next logon).
 */
function set_user_password(int $userId, string $pw, bool $forceChange): void
{
    $hash = password_hash($pw, PASSWORD_DEFAULT);
    $ts = now();
    q(
        'UPDATE iam_users SET password_hash = ?, password_changed_at = ?, must_change_password = ?, updated_at = ? WHERE id = ?',
        [$hash, $ts, $forceChange ? 1 : 0, $ts, $userId]
    );
    q('INSERT INTO iam_password_history (user_id, password_hash, created_at) VALUES (?,?,?)', [$userId, $hash, $ts]);
    // keep a bounded history
    q(
        'DELETE FROM iam_password_history WHERE user_id = ? AND id NOT IN (
            SELECT id FROM (SELECT id FROM iam_password_history WHERE user_id = ? ORDER BY id DESC LIMIT 10) keep)',
        [$userId, $userId]
    );
}

/** Generates a random policy-compliant temporary password. */
function generate_temp_password(array $user, bool $privileged): string
{
    $sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '#@%!*=+'];
    $len = password_min_length($privileged) + 2;
    do {
        $chars = [];
        foreach ($sets as $set) {
            $chars[] = $set[random_int(0, strlen($set) - 1)];
        }
        $all = implode('', $sets);
        while (count($chars) < $len) {
            $chars[] = $all[random_int(0, strlen($all) - 1)];
        }
        for ($i = count($chars) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            [$chars[$i], $chars[$j]] = [$chars[$j], $chars[$i]];
        }
        $pw = implode('', $chars);
    } while (validate_password_rules($pw, $user, $privileged));
    return $pw;
}

/** Human-readable policy summary for display. */
function password_policy_text(bool $privileged): array
{
    return [
        'At least ' . password_min_length($privileged) . ' characters' . ($privileged ? ' (privileged account)' : ' (12 for administrator accounts)'),
        'At least ' . PW_REQUIRED_CLASSES . ' of 4: upper-case A–Z, lower-case a–z, number 0–9, special character ' . implode(' ', str_split(PW_SPECIAL_CHARS)),
        'Must not contain your first name, last name, user ID, the domain name (' . implode(', ', PW_FORBIDDEN_WORDS) . ') or a common password',
        'Must not contain ' . PW_SEQUENCE_LENGTH . ' or more consecutive letters or numbers (e.g. abc, 123)',
        'Must not match any of your last ' . PW_HISTORY_COUNT . ' passwords',
        'Can be changed at most once per ' . PW_MIN_AGE_DAYS . ' day; expires after ' . password_max_age_days($privileged) . ' days',
    ];
}
