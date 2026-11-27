-- Providers table as created by Provider::install() of commit e098a4b (same schema at lot 2),
-- produced by running that code on GLPI 11.0.13 then dumping the table.
-- SPDX-License-Identifier: GPL-3.0-or-later
CREATE TABLE `glpi_plugin_oidcsso_providers` (
  `id` int(10) unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `issuer` varchar(255) NOT NULL,
  `client_id` varchar(255) NOT NULL,
  `client_secret` text DEFAULT NULL,
  `scope` varchar(255) NOT NULL DEFAULT 'openid profile email',
  `map_name` varchar(64) NOT NULL DEFAULT 'login',
  `map_realname` varchar(64) NOT NULL DEFAULT 'family_name',
  `map_firstname` varchar(64) NOT NULL DEFAULT 'given_name',
  `map_email` varchar(64) NOT NULL DEFAULT 'email',
  `map_phone` varchar(64) NOT NULL DEFAULT 'phone_number',
  `map_mobile` varchar(64) NOT NULL DEFAULT '',
  `map_registration_number` varchar(64) NOT NULL DEFAULT 'employee_number',
  `map_phone2` varchar(64) NOT NULL DEFAULT '',
  `map_nickname` varchar(64) NOT NULL DEFAULT '',
  `map_language` varchar(64) NOT NULL DEFAULT '',
  `map_timezone` varchar(64) NOT NULL DEFAULT '',
  `map_begin_date` varchar(64) NOT NULL DEFAULT '',
  `map_end_date` varchar(64) NOT NULL DEFAULT '',
  `verify_signature` tinyint(4) NOT NULL DEFAULT 0,
  `logout_enabled` tinyint(4) NOT NULL DEFAULT 0,
  `sync_on_login` tinyint(4) NOT NULL DEFAULT 0,
  `sync_profiles` tinyint(4) NOT NULL DEFAULT 0,
  `sync_groups` tinyint(4) NOT NULL DEFAULT 0,
  `rule_claims` varchar(255) NOT NULL DEFAULT '',
  `is_active` tinyint(4) NOT NULL DEFAULT 1,
  `date_creation` timestamp NULL DEFAULT NULL,
  `date_mod` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `issuer_client` (`issuer`,`client_id`),
  KEY `is_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;

INSERT INTO `glpi_plugin_oidcsso_providers`
  (`id`, `name`, `issuer`, `client_id`, `client_secret`, `scope`, `map_name`, `map_email`, `verify_signature`,
   `logout_enabled`, `sync_on_login`, `sync_profiles`, `sync_groups`, `rule_claims`, `is_active`, `date_creation`)
VALUES
  (21, 'corporate', 'https://c.example.org/realms/a/', 'client-c', 'dummy-encrypted-c', 'openid profile', 'upn', 'mail',
   1, 1, 1, 0, 1, 'roles, org', 1, '2026-01-02 03:04:05'),
  (22, 'partner', 'https://d.example.org', 'client-d', 'dummy-encrypted-d', 'openid', 'login', '',
   0, 0, 0, 1, 0, '', 0, '2026-01-02 03:04:05');
