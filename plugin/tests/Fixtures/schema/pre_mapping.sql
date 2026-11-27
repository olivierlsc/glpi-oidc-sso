-- Providers table of the first plugin versions: "user_claim" and the former mapping columns.
-- Rebuilt from the upgrade code of commit e098a4b, no release of it is in the repository.
-- SPDX-License-Identifier: GPL-3.0-or-later
CREATE TABLE `glpi_plugin_oidcsso_providers` (
  `id` int unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `issuer` varchar(255) NOT NULL,
  `client_id` varchar(255) NOT NULL,
  `client_secret` text,
  `scope` varchar(255) NOT NULL DEFAULT 'openid profile email',
  `user_claim` varchar(64) NOT NULL DEFAULT 'login',
  `sync_on_login` tinyint NOT NULL DEFAULT 0,
  `map_roles` varchar(64) NOT NULL DEFAULT '',
  `role_rules` text,
  `map_groups` varchar(64) NOT NULL DEFAULT '',
  `group_rules` text,
  `map_entities` varchar(64) NOT NULL DEFAULT '',
  `entity_rules` text,
  `rights_mode` varchar(16) NOT NULL DEFAULT '',
  `sync_entity` tinyint NOT NULL DEFAULT 0,
  `is_active` tinyint NOT NULL DEFAULT 1,
  `date_creation` timestamp NULL DEFAULT NULL,
  `date_mod` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `issuer_client` (`issuer`, `client_id`),
  KEY `is_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC;

INSERT INTO `glpi_plugin_oidcsso_providers`
  (`id`, `name`, `issuer`, `client_id`, `client_secret`, `scope`, `user_claim`, `sync_on_login`, `map_roles`, `is_active`)
VALUES
  (11, 'synchronised', 'https://a.example.org/', 'client-a', 'dummy-encrypted-a', 'openid email', 'upn', 1, 'roles', 1),
  (12, 'not synchronised', 'https://b.example.org', 'client-b', 'dummy-encrypted-b', 'openid', 'login', 0, '', 0);
