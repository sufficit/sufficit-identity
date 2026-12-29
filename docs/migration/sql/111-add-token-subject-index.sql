START TRANSACTION;
CREATE INDEX `IX_OpenIddictTokens_Subject_Status` ON `tokens` (`subject`, `status`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261229194008_AddTokenSubjectIndex', '10.0.16');

COMMIT;
