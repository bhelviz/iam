-- IAM schema (MariaDB / MySQL, InnoDB, utf8mb4)

CREATE TABLE IF NOT EXISTS iam_users (
  id                   INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username             VARCHAR(50)  NOT NULL UNIQUE,
  first_name           VARCHAR(60)  NOT NULL,
  last_name            VARCHAR(60)  NOT NULL DEFAULT '',
  email                VARCHAR(150) NOT NULL DEFAULT '',
  department           VARCHAR(100) NOT NULL DEFAULT '',
  password_hash        VARCHAR(255) NOT NULL,
  status               ENUM('active','disabled') NOT NULL DEFAULT 'active',
  failed_attempts      INT UNSIGNED NOT NULL DEFAULT 0,
  locked_until         DATETIME NULL,
  password_changed_at  DATETIME NOT NULL,
  must_change_password TINYINT(1) NOT NULL DEFAULT 1,
  last_login_at        DATETIME NULL,
  last_login_ip        VARCHAR(45) NULL,
  created_at           DATETIME NOT NULL,
  updated_at           DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_password_history (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id       INT UNSIGNED NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  created_at    DATETIME NOT NULL,
  KEY idx_ph_user (user_id, id),
  CONSTRAINT fk_ph_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_permissions (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  code        VARCHAR(50)  NOT NULL UNIQUE,
  description VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_roles (
  id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name          VARCHAR(60)  NOT NULL UNIQUE,
  description   VARCHAR(255) NOT NULL DEFAULT '',
  is_privileged TINYINT(1)   NOT NULL DEFAULT 0,
  is_system     TINYINT(1)   NOT NULL DEFAULT 0,
  created_at    DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_role_permissions (
  role_id       INT UNSIGNED NOT NULL,
  permission_id INT UNSIGNED NOT NULL,
  PRIMARY KEY (role_id, permission_id),
  CONSTRAINT fk_rp_role FOREIGN KEY (role_id) REFERENCES iam_roles(id) ON DELETE CASCADE,
  CONSTRAINT fk_rp_perm FOREIGN KEY (permission_id) REFERENCES iam_permissions(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_user_roles (
  user_id     INT UNSIGNED NOT NULL,
  role_id     INT UNSIGNED NOT NULL,
  assigned_by INT UNSIGNED NULL,
  assigned_at DATETIME NOT NULL,
  PRIMARY KEY (user_id, role_id),
  CONSTRAINT fk_ur_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE,
  CONSTRAINT fk_ur_role FOREIGN KEY (role_id) REFERENCES iam_roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_applications (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  code        VARCHAR(30)  NOT NULL UNIQUE,
  name        VARCHAR(100) NOT NULL,
  description VARCHAR(255) NOT NULL DEFAULT '',
  owner       VARCHAR(100) NOT NULL DEFAULT '',
  status      ENUM('active','inactive') NOT NULL DEFAULT 'active',
  created_at  DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_app_roles (
  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  application_id INT UNSIGNED NOT NULL,
  name           VARCHAR(60)  NOT NULL,
  description    VARCHAR(255) NOT NULL DEFAULT '',
  created_at     DATETIME NOT NULL,
  UNIQUE KEY uq_app_role (application_id, name),
  CONSTRAINT fk_ar_app FOREIGN KEY (application_id) REFERENCES iam_applications(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_user_app_roles (
  user_id     INT UNSIGNED NOT NULL,
  app_role_id INT UNSIGNED NOT NULL,
  assigned_by INT UNSIGNED NULL,
  assigned_at DATETIME NOT NULL,
  PRIMARY KEY (user_id, app_role_id),
  CONSTRAINT fk_uar_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE,
  CONSTRAINT fk_uar_role FOREIGN KEY (app_role_id) REFERENCES iam_app_roles(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_audit_log (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    INT UNSIGNED NULL,
  username   VARCHAR(50)  NOT NULL DEFAULT '',
  action     VARCHAR(50)  NOT NULL,
  target     VARCHAR(150) NOT NULL DEFAULT '',
  details    TEXT NULL,
  ip         VARCHAR(45)  NOT NULL DEFAULT '',
  created_at DATETIME NOT NULL,
  KEY idx_audit_time (created_at),
  KEY idx_audit_action (action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_notifications (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  type        VARCHAR(30)  NOT NULL,
  message     VARCHAR(500) NOT NULL,
  notify_date DATE NOT NULL,
  emailed     TINYINT(1) NOT NULL DEFAULT 0,
  created_at  DATETIME NOT NULL,
  read_at     DATETIME NULL,
  UNIQUE KEY uq_notify_day (user_id, type, notify_date),
  CONSTRAINT fk_n_user FOREIGN KEY (user_id) REFERENCES iam_users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS iam_settings (
  k VARCHAR(50)  NOT NULL PRIMARY KEY,
  v VARCHAR(255) NOT NULL DEFAULT ''
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
