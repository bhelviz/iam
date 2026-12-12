<?php
// ---------------------------------------------------------------
// IAM configuration
// ---------------------------------------------------------------

const APP_NAME = 'Identity & Access Management';
const APP_TIMEZONE = 'Asia/Kolkata';

// Database
const DB_HOST = 'localhost';
const DB_NAME = 'vibedb';
const DB_USER = 'vibedb';
const DB_PASS = 'dbvibe';

// ---------------- Password policy ----------------
// 1a. Minimum length (privileged = administrator / root accounts)
const PW_MIN_LENGTH            = 10;
const PW_MIN_LENGTH_PRIVILEGED = 12;
// 1e. Allowed special characters: # @ % ! ^ * = - + ; . :
const PW_SPECIAL_CHARS         = '#@%!^*=-+;.:';
// 1b-e. Number of character classes (out of 4) that must be present
const PW_REQUIRED_CLASSES      = 3;
// 2. Forbidden content
const PW_FORBIDDEN_WORDS       = ['bhel'];        // domain name(s)
const PW_SEQUENCE_LENGTH       = 3;               // 3+ consecutive letters/numbers (abc, 123)
const PW_BLOCK_DESCENDING_SEQ  = true;            // also block cba, 321
// 3. Password history
const PW_HISTORY_COUNT         = 3;
// 4. Minimum password age (days)
const PW_MIN_AGE_DAYS          = 1;
// 5/6. Maximum password age (days)
const PW_MAX_AGE_DAYS            = 90;
const PW_MAX_AGE_DAYS_PRIVILEGED = 30;
// 7. Expiry notification: start N days before expiry, then daily
const PW_NOTIFY_DAYS_BEFORE    = 5;
// 8/9. Account lockout
const LOCKOUT_THRESHOLD        = 10;
const LOCKOUT_DURATION_MIN     = 30;

// ---------------- Session / captcha ----------------
const SESSION_IDLE_TIMEOUT_MIN = 15;
const CAPTCHA_LENGTH           = 6;
const CAPTCHA_TTL_SEC          = 300;

// ---------------- E-mail ----------------
// XAMPP's mail() needs sendmail/SMTP configured in php.ini. While disabled,
// notifications are still stored and shown in the application.
const MAIL_ENABLED = false;
const MAIL_FROM    = 'iam-noreply@localhost';
