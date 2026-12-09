START TRANSACTION;
CREATE TABLE `accountnotificationpreferences` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `kind` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `channel` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `enabled` tinyint(1) NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_accountnotificationpreferences` PRIMARY KEY (`id`),
    CONSTRAINT `FK_accountnotificationpreferences_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `IX_accountnotificationpreferences_user_kind_channel` ON `accountnotificationpreferences` (`userid`, `kind`, `channel`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261209182452_AddAccountNotificationPreferences', '10.0.14');

COMMIT;
