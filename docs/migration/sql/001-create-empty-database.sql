CREATE TABLE IF NOT EXISTS `__sufficit_identity_migrations` (
    `MigrationId` varchar(150) CHARACTER SET utf8mb4 NOT NULL,
    `ProductVersion` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK___sufficit_identity_migrations` PRIMARY KEY (`MigrationId`)
) CHARACTER SET=utf8mb4;

START TRANSACTION;
ALTER DATABASE CHARACTER SET utf8mb4;

CREATE TABLE `applications` (
    `id` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `application_type` varchar(50) CHARACTER SET utf8mb4 NULL,
    `client_id` varchar(100) CHARACTER SET utf8mb4 NULL,
    `client_secret` longtext CHARACTER SET utf8mb4 NULL,
    `client_type` varchar(50) CHARACTER SET utf8mb4 NULL,
    `concurrency_token` varchar(50) CHARACTER SET utf8mb4 NULL,
    `consent_type` varchar(50) CHARACTER SET utf8mb4 NULL,
    `display_name` longtext CHARACTER SET utf8mb4 NULL,
    `display_names` longtext CHARACTER SET utf8mb4 NULL,
    `json_web_key_set` longtext CHARACTER SET utf8mb4 NULL,
    `permissions` longtext CHARACTER SET utf8mb4 NULL,
    `post_logout_redirect_uris` longtext CHARACTER SET utf8mb4 NULL,
    `properties` longtext CHARACTER SET utf8mb4 NULL,
    `redirect_uris` longtext CHARACTER SET utf8mb4 NULL,
    `requirements` longtext CHARACTER SET utf8mb4 NULL,
    `settings` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_applications` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `dataprotectionkeys` (
    `id` int NOT NULL AUTO_INCREMENT,
    `friendlyname` longtext CHARACTER SET utf8mb4 NULL,
    `xml` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_dataprotectionkeys` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `roles` (
    `id` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `name` varchar(256) CHARACTER SET utf8mb4 NULL,
    `normalizedname` varchar(256) CHARACTER SET utf8mb4 NULL,
    `concurrencystamp` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_roles` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `scopes` (
    `id` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `concurrency_token` varchar(50) CHARACTER SET utf8mb4 NULL,
    `description` longtext CHARACTER SET utf8mb4 NULL,
    `descriptions` longtext CHARACTER SET utf8mb4 NULL,
    `display_name` longtext CHARACTER SET utf8mb4 NULL,
    `display_names` longtext CHARACTER SET utf8mb4 NULL,
    `name` varchar(200) CHARACTER SET utf8mb4 NULL,
    `properties` longtext CHARACTER SET utf8mb4 NULL,
    `resources` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_scopes` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `userpasskeys` (
    `credentialid` varbinary(1024) NOT NULL,
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `publickey` longblob NOT NULL,
    `name` longtext CHARACTER SET utf8mb4 NULL,
    `createdat` datetime(6) NOT NULL,
    `signcount` int unsigned NOT NULL,
    `transports` longtext CHARACTER SET utf8mb4 NOT NULL,
    `isuserverified` tinyint(1) NOT NULL,
    `isbackupeligible` tinyint(1) NOT NULL,
    `isbackedup` tinyint(1) NOT NULL,
    `attestationobject` longblob NOT NULL,
    `clientdatajson` longblob NOT NULL,
    CONSTRAINT `PK_userpasskeys` PRIMARY KEY (`credentialid`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `users` (
    `id` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `timestamp` timestamp NOT NULL DEFAULT (UTC_TIMESTAMP()) ON UPDATE CURRENT_TIMESTAMP(),
    `username` varchar(256) CHARACTER SET utf8mb4 NULL,
    `normalizedusername` varchar(256) CHARACTER SET utf8mb4 NULL,
    `email` varchar(256) CHARACTER SET utf8mb4 NULL,
    `normalizedemail` varchar(256) CHARACTER SET utf8mb4 NULL,
    `emailconfirmed` tinyint(1) NOT NULL,
    `passwordhash` longtext CHARACTER SET utf8mb4 NULL,
    `securitystamp` longtext CHARACTER SET utf8mb4 NULL,
    `concurrencystamp` longtext CHARACTER SET utf8mb4 NULL,
    `phonenumber` longtext CHARACTER SET utf8mb4 NULL,
    `phonenumberconfirmed` tinyint(1) NOT NULL,
    `twofactorenabled` tinyint(1) NOT NULL,
    `lockoutend` datetime(6) NULL,
    `lockoutenabled` tinyint(1) NOT NULL,
    `accessfailedcount` int NOT NULL,
    CONSTRAINT `PK_users` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `authorizations` (
    `id` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `application_id` varchar(100) CHARACTER SET utf8mb4 NULL,
    `concurrency_token` varchar(50) CHARACTER SET utf8mb4 NULL,
    `creation_date` datetime(6) NULL,
    `properties` longtext CHARACTER SET utf8mb4 NULL,
    `scopes` longtext CHARACTER SET utf8mb4 NULL,
    `status` varchar(50) CHARACTER SET utf8mb4 NULL,
    `subject` varchar(400) CHARACTER SET utf8mb4 NULL,
    `type` varchar(50) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_authorizations` PRIMARY KEY (`id`),
    CONSTRAINT `FK_authorizations_applications_application_id` FOREIGN KEY (`application_id`) REFERENCES `applications` (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `roleclaims` (
    `id` int NOT NULL AUTO_INCREMENT,
    `roleid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `claimtype` longtext CHARACTER SET utf8mb4 NULL,
    `claimvalue` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_roleclaims` PRIMARY KEY (`id`),
    CONSTRAINT `FK_roleclaims_roles_roleid` FOREIGN KEY (`roleid`) REFERENCES `roles` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `userclaims` (
    `id` int NOT NULL AUTO_INCREMENT,
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `claimtype` longtext CHARACTER SET utf8mb4 NULL,
    `claimvalue` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_userclaims` PRIMARY KEY (`id`),
    CONSTRAINT `FK_userclaims_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `userlogins` (
    `loginprovider` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `providerkey` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `providerdisplayname` longtext CHARACTER SET utf8mb4 NULL,
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_userlogins` PRIMARY KEY (`loginprovider`, `providerkey`),
    CONSTRAINT `FK_userlogins_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `userroles` (
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `roleid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_userroles` PRIMARY KEY (`userid`, `roleid`),
    CONSTRAINT `FK_userroles_roles_roleid` FOREIGN KEY (`roleid`) REFERENCES `roles` (`id`) ON DELETE CASCADE,
    CONSTRAINT `FK_userroles_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `usertokens` (
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `loginprovider` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `name` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `value` longtext CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_usertokens` PRIMARY KEY (`userid`, `loginprovider`, `name`),
    CONSTRAINT `FK_usertokens_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `tokens` (
    `id` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `application_id` varchar(100) CHARACTER SET utf8mb4 NULL,
    `authorization_id` varchar(100) CHARACTER SET utf8mb4 NULL,
    `concurrency_token` varchar(50) CHARACTER SET utf8mb4 NULL,
    `creation_date` datetime(6) NULL,
    `expiration_date` datetime(6) NULL,
    `payload` longtext CHARACTER SET utf8mb4 NULL,
    `properties` longtext CHARACTER SET utf8mb4 NULL,
    `redemption_date` datetime(6) NULL,
    `reference_id` varchar(100) CHARACTER SET utf8mb4 NULL,
    `status` varchar(50) CHARACTER SET utf8mb4 NULL,
    `subject` varchar(400) CHARACTER SET utf8mb4 NULL,
    `type` varchar(150) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_tokens` PRIMARY KEY (`id`),
    CONSTRAINT `FK_tokens_applications_application_id` FOREIGN KEY (`application_id`) REFERENCES `applications` (`id`),
    CONSTRAINT `FK_tokens_authorizations_authorization_id` FOREIGN KEY (`authorization_id`) REFERENCES `authorizations` (`id`)
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `AK_OpenIddictApplications_ClientId` ON `applications` (`client_id`);

CREATE INDEX `IX_OpenIddictAuthorizations_ApplicationId_Status_Subject_Type` ON `authorizations` (`application_id`, `status`, `subject`, `type`);

CREATE INDEX `IX_roleclaims_roleid` ON `roleclaims` (`roleid`);

CREATE UNIQUE INDEX `RoleNameIndex` ON `roles` (`normalizedname`);

CREATE UNIQUE INDEX `AK_OpenIddictScopes_Name` ON `scopes` (`name`);

CREATE UNIQUE INDEX `AK_OpenIddictTokens_ReferenceId` ON `tokens` (`reference_id`);

CREATE INDEX `IX_OpenIddictTokens_ApplicationId_Status_Subject_Type` ON `tokens` (`application_id`, `status`, `subject`, `type`);

CREATE INDEX `IX_OpenIddictTokens_AuthorizationId` ON `tokens` (`authorization_id`);

CREATE INDEX `IX_userclaims_userid` ON `userclaims` (`userid`);

CREATE INDEX `IX_userlogins_userid` ON `userlogins` (`userid`);

CREATE INDEX `IX_userpasskeys_userid` ON `userpasskeys` (`userid`);

CREATE INDEX `IX_userroles_roleid` ON `userroles` (`roleid`);

CREATE INDEX `EmailIndex` ON `users` (`normalizedemail`);

CREATE UNIQUE INDEX `UserNameIndex` ON `users` (`normalizedusername`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260726213918_Initial', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `brandingthemes` (
    `id` int NOT NULL AUTO_INCREMENT,
    `name` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `isactive` tinyint(1) NOT NULL,
    `logourl` varchar(512) CHARACTER SET utf8mb4 NULL,
    `faviconurl` varchar(512) CHARACTER SET utf8mb4 NULL,
    `headericonurl` varchar(512) CHARACTER SET utf8mb4 NULL,
    `backgroundimageurl` varchar(512) CHARACTER SET utf8mb4 NULL,
    `brandcolor` varchar(7) CHARACTER SET utf8mb4 NULL,
    `brandhovercolor` varchar(7) CHARACTER SET utf8mb4 NULL,
    `brandsoftcolor` varchar(7) CHARACTER SET utf8mb4 NULL,
    `themecolor` varchar(7) CHARACTER SET utf8mb4 NULL,
    `title` varchar(200) CHARACTER SET utf8mb4 NULL,
    `brandname` varchar(100) CHARACTER SET utf8mb4 NULL,
    `brandsubtitle` varchar(100) CHARACTER SET utf8mb4 NULL,
    `createdat` datetime(6) NOT NULL,
    `updatedat` datetime(6) NOT NULL,
    CONSTRAINT `PK_brandingthemes` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_brandingthemes_isactive` ON `brandingthemes` (`isactive`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260729025623_AddBrandingThemes', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `brandingthemes` ADD `avatarurltemplate` varchar(512) CHARACTER SET utf8mb4 NULL;

CREATE TABLE `managementauditevents` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `occurredatutc` datetime(6) NOT NULL,
    `operatorsubject` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `operatordisplayname` varchar(255) CHARACTER SET utf8mb4 NULL,
    `capability` varchar(150) CHARACTER SET utf8mb4 NOT NULL,
    `resourcetype` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `resourceid` varchar(255) CHARACTER SET utf8mb4 NULL,
    `contextid` varchar(255) CHARACTER SET utf8mb4 NULL,
    `authorizationoutcome` varchar(50) CHARACTER SET utf8mb4 NOT NULL,
    `operationoutcome` varchar(50) CHARACTER SET utf8mb4 NOT NULL,
    `reasoncode` varchar(100) CHARACTER SET utf8mb4 NULL,
    `correlationid` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `authenticationmethods` varchar(255) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_managementauditevents` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_managementauditevents_occurredatutc` ON `managementauditevents` (`occurredatutc`);

CREATE INDEX `IX_managementauditevents_resource` ON `managementauditevents` (`resourcetype`, `resourceid`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260729221512_AddManagementAuditEvents', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `scimgroups` (
    `id` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `externalid` varchar(255) CHARACTER SET utf8mb4 NULL,
    `displayname` varchar(256) CHARACTER SET utf8mb4 NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    `concurrencystamp` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_scimgroups` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `scimuserprofiles` (
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `externalid` varchar(255) CHARACTER SET utf8mb4 NULL,
    `displayname` varchar(256) CHARACTER SET utf8mb4 NULL,
    `formattedname` varchar(256) CHARACTER SET utf8mb4 NULL,
    `familyname` varchar(256) CHARACTER SET utf8mb4 NULL,
    `givenname` varchar(256) CHARACTER SET utf8mb4 NULL,
    `middlename` varchar(256) CHARACTER SET utf8mb4 NULL,
    `honorificprefix` varchar(256) CHARACTER SET utf8mb4 NULL,
    `honorificsuffix` varchar(256) CHARACTER SET utf8mb4 NULL,
    `title` varchar(256) CHARACTER SET utf8mb4 NULL,
    `usertype` varchar(256) CHARACTER SET utf8mb4 NULL,
    `preferredlanguage` varchar(35) CHARACTER SET utf8mb4 NULL,
    `locale` varchar(35) CHARACTER SET utf8mb4 NULL,
    `timezone` varchar(100) CHARACTER SET utf8mb4 NULL,
    `createdatutc` datetime(6) NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_scimuserprofiles` PRIMARY KEY (`userid`),
    CONSTRAINT `FK_scimuserprofiles_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `scimgroupgroupmembers` (
    `groupid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `membergroupid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_scimgroupgroupmembers` PRIMARY KEY (`groupid`, `membergroupid`),
    CONSTRAINT `FK_scimgroupgroupmembers_scimgroups_groupid` FOREIGN KEY (`groupid`) REFERENCES `scimgroups` (`id`) ON DELETE CASCADE,
    CONSTRAINT `FK_scimgroupgroupmembers_scimgroups_membergroupid` FOREIGN KEY (`membergroupid`) REFERENCES `scimgroups` (`id`) ON DELETE RESTRICT
) CHARACTER SET=utf8mb4;

CREATE TABLE `scimgroupusermembers` (
    `groupid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_scimgroupusermembers` PRIMARY KEY (`groupid`, `userid`),
    CONSTRAINT `FK_scimgroupusermembers_scimgroups_groupid` FOREIGN KEY (`groupid`) REFERENCES `scimgroups` (`id`) ON DELETE CASCADE,
    CONSTRAINT `FK_scimgroupusermembers_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_scimgroupgroupmembers_membergroupid` ON `scimgroupgroupmembers` (`membergroupid`);

CREATE INDEX `IX_scimgroups_displayname` ON `scimgroups` (`displayname`);

CREATE INDEX `IX_scimgroups_externalid` ON `scimgroups` (`externalid`);

CREATE INDEX `IX_scimgroupusermembers_userid` ON `scimgroupusermembers` (`userid`);

CREATE INDEX `IX_scimuserprofiles_externalid` ON `scimuserprofiles` (`externalid`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260730220100_AddScimProvisioning', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `users` ADD `createdatutc` datetime(6) NULL;

UPDATE `users` SET `createdatutc` = `timestamp` WHERE `createdatutc` IS NULL;

ALTER TABLE `users` MODIFY COLUMN `createdatutc` datetime(6) NOT NULL DEFAULT (UTC_TIMESTAMP(6));

CREATE INDEX `IX_users_createdatutc` ON `users` (`createdatutc`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260804020337_AddUserCreatedAtUtc', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `ssfsetdeliveries` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `streamid` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `jti` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `setpayload` longtext CHARACTER SET utf8mb4 NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `consumedat` datetime(6) NULL,
    CONSTRAINT `PK_ssfsetdeliveries` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `ssfstreams` (
    `id` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `streamid` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `audience` varchar(256) CHARACTER SET utf8mb4 NOT NULL,
    `deliverymethod` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `endpoint` varchar(512) CHARACTER SET utf8mb4 NULL,
    `authorization` varchar(512) CHARACTER SET utf8mb4 NULL,
    `status` varchar(16) CHARACTER SET utf8mb4 NOT NULL,
    `verificationstate` varchar(16) CHARACTER SET utf8mb4 NOT NULL,
    `subjectscope` varchar(512) CHARACTER SET utf8mb4 NOT NULL,
    `eventsrequested` varchar(1024) CHARACTER SET utf8mb4 NOT NULL,
    `description` varchar(256) CHARACTER SET utf8mb4 NULL,
    `createdatutc` datetime(6) NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_ssfstreams` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_ssfsetdeliveries_jti` ON `ssfsetdeliveries` (`jti`);

CREATE INDEX `IX_ssfsetdeliveries_streamid_consumedat` ON `ssfsetdeliveries` (`streamid`, `consumedat`);

CREATE UNIQUE INDEX `AK_ssfstreams_streamid` ON `ssfstreams` (`streamid`);

CREATE INDEX `IX_ssfstreams_status` ON `ssfstreams` (`status`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260805202819_AddSsfStreams', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `oidcusersessions` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `sessionid` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `subject` varchar(400) CHARACTER SET utf8mb4 NOT NULL,
    `remoteipaddress` varchar(64) CHARACTER SET utf8mb4 NULL,
    `useragent` varchar(512) CHARACTER SET utf8mb4 NULL,
    `createdatutc` datetime(6) NOT NULL,
    `lastactivityutc` datetime(6) NOT NULL,
    `expiresutc` datetime(6) NULL,
    `protectedticket` longblob NOT NULL,
    CONSTRAINT `PK_oidcusersessions` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `AK_oidcusersessions_sessionid` ON `oidcusersessions` (`sessionid`);

CREATE INDEX `IX_oidcusersessions_expiresutc` ON `oidcusersessions` (`expiresutc`);

CREATE INDEX `IX_oidcusersessions_subject` ON `oidcusersessions` (`subject`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260806131249_AddOidcUserSessions', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `ssfstreams` MODIFY COLUMN `authorization` longtext CHARACTER SET utf8mb4 NULL;

CREATE TABLE `vaultkeys` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `keyname` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `keyversion` int NOT NULL,
    `purpose` varchar(16) CHARACTER SET utf8mb4 NOT NULL,
    `wrappedkey` longblob NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `retiredatutc` datetime(6) NULL,
    CONSTRAINT `PK_vaultkeys` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `AK_vaultkeys_keyname_keyversion` ON `vaultkeys` (`keyname`, `keyversion`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260806162913_AddVaultKeys', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `identityapplicationusageevents` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `occurredatutc` datetime(6) NOT NULL,
    `clientid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `eventtype` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `endpointtype` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `granttype` varchar(100) CHARACTER SET utf8mb4 NULL,
    `outcome` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `subjecthash` varchar(64) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_identityapplicationusageevents` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `identitymetricsconfiguration` (
    `id` int NOT NULL,
    `enabled` tinyint(1) NOT NULL,
    `retentiondays` int NOT NULL,
    `exportenabled` tinyint(1) NOT NULL,
    `provider` varchar(50) CHARACTER SET utf8mb4 NOT NULL,
    `endpoint` varchar(1024) CHARACTER SET utf8mb4 NULL,
    `database` varchar(255) CHARACTER SET utf8mb4 NULL,
    `authorizationscheme` varchar(32) CHARACTER SET utf8mb4 NULL,
    `username` varchar(255) CHARACTER SET utf8mb4 NULL,
    `secretciphertext` longtext CHARACTER SET utf8mb4 NULL,
    `timeoutseconds` int NOT NULL,
    `batchsize` int NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_identitymetricsconfiguration` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_identityusage_clientid_occurredatutc` ON `identityapplicationusageevents` (`clientid`, `occurredatutc`);

CREATE INDEX `IX_identityusage_eventtype_occurredatutc` ON `identityapplicationusageevents` (`eventtype`, `occurredatutc`);

CREATE INDEX `IX_identityusage_occurredatutc` ON `identityapplicationusageevents` (`occurredatutc`);

INSERT INTO `identitymetricsconfiguration` (`id`, `enabled`, `retentiondays`, `exportenabled`, `provider`, `timeoutseconds`, `batchsize`, `updatedatutc`)
VALUES (1, TRUE, 90, FALSE, 'internal', 10, 250, TIMESTAMP '2026-08-07 02:08:59');

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260807020859_AddIdentityApplicationMetrics', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `ssfstreams` ADD `ownerclientid` varchar(100) CHARACTER SET utf8mb4 NULL;

ALTER TABLE `ssfstreams` ADD `verificationchallengehash` varchar(43) CHARACTER SET utf8mb4 NULL;

ALTER TABLE `ssfstreams` ADD `verificationexpiresatutc` datetime(6) NULL;

ALTER TABLE `ssfsetdeliveries` ADD `deliverykey` varchar(64) CHARACTER SET utf8mb4 NULL;

UPDATE `ssfstreams`
SET `ownerclientid` = `audience`
WHERE `ownerclientid` IS NULL;

CREATE INDEX `IX_ssfstreams_ownerclientid_status` ON `ssfstreams` (`ownerclientid`, `status`);

CREATE UNIQUE INDEX `AK_ssfsetdeliveries_deliverykey` ON `ssfsetdeliveries` (`deliverykey`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260807135147_HardenSsfStreams', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `cibapendingstates` (
    `authreqid` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `clientid` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `subject` varchar(400) CHARACTER SET utf8mb4 NOT NULL,
    `scopesjson` varchar(2048) CHARACTER SET utf8mb4 NOT NULL,
    `bindingmessage` varchar(180) CHARACTER SET utf8mb4 NULL,
    `expiresatutc` datetime(6) NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `lastpollatutc` datetime(6) NOT NULL,
    `approvedsubject` varchar(400) CHARACTER SET utf8mb4 NULL,
    `state` varchar(16) CHARACTER SET utf8mb4 NOT NULL,
    `consumptionid` varchar(64) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_cibapendingstates` PRIMARY KEY (`authreqid`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `dpopreplayentries` (
    `key` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `expiresatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_dpopreplayentries` PRIMARY KEY (`key`)
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `AK_cibapendingstates_consumptionid` ON `cibapendingstates` (`consumptionid`);

CREATE INDEX `IX_cibapendingstates_state_expiresatutc` ON `cibapendingstates` (`state`, `expiresatutc`);

CREATE INDEX `IX_dpopreplayentries_expiresatutc` ON `dpopreplayentries` (`expiresatutc`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260807140821_AddAtomicProtocolState', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `managementclientdrafts` (
    `id` char(36) COLLATE ascii_general_ci NOT NULL,
    `ownersubject` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `profile` varchar(40) CHARACTER SET utf8mb4 NOT NULL,
    `currentstep` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `status` varchar(24) CHARACTER SET utf8mb4 NOT NULL,
    `protectedpayload` longtext CHARACTER SET utf8mb4 NOT NULL,
    `version` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `createdclientid` varchar(100) CHARACTER SET utf8mb4 NULL,
    `createdatutc` datetime(6) NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    `expiresatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_managementclientdrafts` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_managementclientdrafts_expiresatutc` ON `managementclientdrafts` (`expiresatutc`);

CREATE INDEX `IX_managementclientdrafts_owner_status_updated` ON `managementclientdrafts` (`ownersubject`, `status`, `updatedatutc`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260807161036_AddManagementClientDrafts', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `vaultsecrets` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `name` varchar(128) CHARACTER SET utf8mb4 NOT NULL,
    `ciphertext` longtext CHARACTER SET utf8mb4 NOT NULL,
    `aadjson` longtext CHARACTER SET utf8mb4 NULL,
    `updatedatutc` datetime(6) NOT NULL,
    `updatedby` varchar(128) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_vaultsecrets` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `AK_vaultsecrets_name` ON `vaultsecrets` (`name`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260808173938_AddVaultSecrets', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `vaultkeys` ADD `publicjwk` longtext CHARACTER SET utf8mb4 NULL;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260808174200_AddVaultSigningKeyJwk', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `vaultpersonalsecrets` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `ownersubject` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `namespace` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `name` varchar(128) CHARACTER SET utf8mb4 NOT NULL,
    `ciphertext` longtext CHARACTER SET utf8mb4 NOT NULL,
    `aadjson` longtext CHARACTER SET utf8mb4 NULL,
    `updatedatutc` datetime(6) NOT NULL,
    `updatedby` varchar(128) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_vaultpersonalsecrets` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `AK_vaultpersonalsecrets_owner_namespace_name` ON `vaultpersonalsecrets` (`ownersubject`, `namespace`, `name`);

CREATE INDEX `IX_vaultpersonalsecrets_owner_namespace` ON `vaultpersonalsecrets` (`ownersubject`, `namespace`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260808191220_AddVaultPersonalSecrets', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `vaultkeys` ADD `lifecycleversion` int NOT NULL DEFAULT 0;

ALTER TABLE `vaultkeys` ADD `retireafterutc` datetime(6) NULL;

ALTER TABLE `vaultkeys` ADD `revokedatutc` datetime(6) NULL;

ALTER TABLE `vaultkeys` ADD `signingstate` varchar(16) CHARACTER SET utf8mb4 NULL;

UPDATE vaultkeys SET signingstate = 'Retired' WHERE purpose = 'signing' AND retiredatutc IS NOT NULL;

UPDATE vaultkeys AS currentkey INNER JOIN (SELECT keyname, MAX(keyversion) AS activeversion FROM vaultkeys WHERE purpose = 'signing' AND retiredatutc IS NULL GROUP BY keyname) AS latest ON latest.keyname = currentkey.keyname SET currentkey.signingstate = CASE WHEN currentkey.keyversion = latest.activeversion THEN 'Active' ELSE 'Retiring' END, currentkey.retireafterutc = CASE WHEN currentkey.keyversion = latest.activeversion THEN NULL ELSE DATE_ADD(UTC_TIMESTAMP(6), INTERVAL 14 DAY) END WHERE currentkey.purpose = 'signing' AND currentkey.retiredatutc IS NULL;

CREATE TABLE `vaultsigningkeylocks` (
    `keyname` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `ownerid` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `expiresatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_vaultsigningkeylocks` PRIMARY KEY (`keyname`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `vaultsigningkeyoperations` (
    `operationid` varchar(80) CHARACTER SET utf8mb4 NOT NULL,
    `keyname` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `keyversion` int NOT NULL,
    `previouskeyversion` int NULL,
    `action` varchar(24) CHARACTER SET utf8mb4 NOT NULL,
    `reason` varchar(256) CHARACTER SET utf8mb4 NULL,
    `occurredatutc` datetime(6) NOT NULL,
    `retireafterutc` datetime(6) NULL,
    CONSTRAINT `PK_vaultsigningkeyoperations` PRIMARY KEY (`operationid`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_vaultsigningkeyoperations_keyname_occurred` ON `vaultsigningkeyoperations` (`keyname`, `occurredatutc`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260809224037_AddVaultSigningKeyLifecycle', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `vaultsecrets` DROP INDEX `AK_vaultsecrets_name`;

ALTER TABLE `vaultsecrets` ADD `contextid` varchar(64) CHARACTER SET utf8mb4 NOT NULL DEFAULT '';

ALTER TABLE `vaultsecrets` ADD `namespace` varchar(64) CHARACTER SET utf8mb4 NOT NULL DEFAULT '';

ALTER TABLE `vaultsecrets` ADD `ownersubject` varchar(128) CHARACTER SET utf8mb4 NOT NULL DEFAULT '';

UPDATE vaultsecrets SET contextid = 'global', namespace = LOWER(SUBSTRING_INDEX(TRIM(name), '/', 1)), ownersubject = CASE WHEN TRIM(updatedby) = '' THEN 'legacy-migration' ELSE LEFT(TRIM(updatedby), 128) END;

CREATE UNIQUE INDEX `AK_vaultsecrets_context_name` ON `vaultsecrets` (`contextid`, `name`);

CREATE INDEX `IX_vaultsecrets_context_namespace` ON `vaultsecrets` (`contextid`, `namespace`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260809230136_AddVaultSecretNamespaces', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `tokens` MODIFY COLUMN `reference_id` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE `ssfstreams` MODIFY COLUMN `verificationchallengehash` varchar(43) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE `ssfstreams` MODIFY COLUMN `streamid` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;

ALTER TABLE `ssfsetdeliveries` MODIFY COLUMN `streamid` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;

ALTER TABLE `ssfsetdeliveries` MODIFY COLUMN `deliverykey` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE `oidcusersessions` MODIFY COLUMN `sessionid` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;

ALTER TABLE `managementclientdrafts` MODIFY COLUMN `id` char(36) COLLATE ascii_bin NOT NULL;

ALTER TABLE `dpopreplayentries` MODIFY COLUMN `key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;

ALTER TABLE `cibapendingstates` MODIFY COLUMN `consumptionid` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE `cibapendingstates` MODIFY COLUMN `authreqid` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260814202136_UseBinaryCollationForOpaqueIdentifiers', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `vaultsecrets` ADD `expiresatutc` datetime(6) NULL;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260816221816_AddVaultSecretExpiration', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `oauthclientcredentials` (
    `id` char(36) COLLATE ascii_general_ci NOT NULL,
    `clientid` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    `kind` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `label` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `secrethash` varchar(1024) CHARACTER SET utf8mb4 NOT NULL,
    `secrethint` varchar(12) CHARACTER SET utf8mb4 NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `notbeforeutc` datetime(6) NULL,
    `expiresatutc` datetime(6) NULL,
    `revokedatutc` datetime(6) NULL,
    `revocationreason` varchar(256) CHARACTER SET utf8mb4 NULL,
    `concurrencytoken` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_oauthclientcredentials` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_oauthclientcredentials_client_kind_status` ON `oauthclientcredentials` (`clientid`, `kind`, `revokedatutc`, `expiresatutc`);

CREATE INDEX `IX_oauthclientcredentials_expiresatutc` ON `oauthclientcredentials` (`expiresatutc`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260820143602_AddOAuthClientCredentials', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `protocolstateentries` (
    `key` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    `purpose` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `payload` longblob NOT NULL,
    `expiresatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_protocolstateentries` PRIMARY KEY (`key`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_protocolstateentries_expiresatutc` ON `protocolstateentries` (`expiresatutc`);

CREATE INDEX `IX_protocolstateentries_purpose` ON `protocolstateentries` (`purpose`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260830224108_AddProtocolStateEntries', '10.0.16');

COMMIT;

START TRANSACTION;
DROP TABLE `vaultpersonalsecrets`;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260902194143_DropVaultPersonalSecrets', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `vaultsecrets` DROP INDEX `AK_vaultsecrets_context_name`;

ALTER TABLE `vaultsecrets` DROP INDEX `IX_vaultsecrets_context_namespace`;

ALTER TABLE `vaultsecrets` ADD `type` varchar(16) CHARACTER SET utf8mb4 NOT NULL DEFAULT '';

ALTER TABLE `vaultsecrets` ADD COLUMN `contextid_bin` binary(16) NULL, ADD COLUMN `ownersubject_bin` binary(16) NULL;

UPDATE `vaultsecrets` `v` JOIN (  SELECT `id`,     CASE       WHEN LOWER(TRIM(`contextid`)) LIKE 'user-%' THEN 'user'       WHEN LOWER(TRIM(`contextid`)) LIKE 'tenant-%' THEN 'tenant'       WHEN LOWER(TRIM(`contextid`)) LIKE 'client-%' THEN 'client'       WHEN TRIM(`contextid`) REGEXP '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$' THEN 'client'       ELSE 'global'     END AS `derived_type`,     CASE       WHEN LOWER(TRIM(`contextid`)) LIKE 'user-%' THEN SUBSTRING(TRIM(`contextid`), 6)       WHEN LOWER(TRIM(`contextid`)) LIKE 'tenant-%' THEN SUBSTRING(TRIM(`contextid`), 8)       WHEN LOWER(TRIM(`contextid`)) LIKE 'client-%' THEN SUBSTRING(TRIM(`contextid`), 8)       ELSE TRIM(`contextid`)     END AS `bare`   FROM `vaultsecrets` ) `n` ON `n`.`id` = `v`.`id` SET `v`.`type` = `n`.`derived_type`,   `v`.`contextid_bin` = CASE     WHEN `n`.`derived_type` = 'global' THEN UNHEX('00000000000000000000000000000000')     WHEN `n`.`bare` REGEXP '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$' THEN UNHEX(CONCAT(SUBSTRING(`n`.`bare`,7,2),SUBSTRING(`n`.`bare`,5,2),SUBSTRING(`n`.`bare`,3,2),SUBSTRING(`n`.`bare`,1,2),SUBSTRING(`n`.`bare`,12,2),SUBSTRING(`n`.`bare`,10,2),SUBSTRING(`n`.`bare`,17,2),SUBSTRING(`n`.`bare`,15,2),SUBSTRING(`n`.`bare`,20,4),SUBSTRING(`n`.`bare`,25,12)))     ELSE UNHEX('00000000000000000000000000000000')   END;

UPDATE `vaultsecrets` SET `ownersubject_bin` = `contextid_bin` WHERE `type` = 'user';

UPDATE `vaultsecrets` `v` JOIN (  SELECT `id`,     CASE       WHEN LOWER(TRIM(`ownersubject`)) LIKE 'user-%' THEN SUBSTRING(TRIM(`ownersubject`), 6)       ELSE TRIM(`ownersubject`)     END AS `bare`   FROM `vaultsecrets`   WHERE `type` IS NULL OR `type` <> 'user' ) `n` ON `n`.`id` = `v`.`id` SET `v`.`ownersubject_bin` = CASE     WHEN `n`.`bare` REGEXP '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$' THEN UNHEX(CONCAT(SUBSTRING(`n`.`bare`,7,2),SUBSTRING(`n`.`bare`,5,2),SUBSTRING(`n`.`bare`,3,2),SUBSTRING(`n`.`bare`,1,2),SUBSTRING(`n`.`bare`,12,2),SUBSTRING(`n`.`bare`,10,2),SUBSTRING(`n`.`bare`,17,2),SUBSTRING(`n`.`bare`,15,2),SUBSTRING(`n`.`bare`,20,4),SUBSTRING(`n`.`bare`,25,12)))     ELSE UNHEX('00000000000000000000000000000000')   END;

ALTER TABLE `vaultsecrets` DROP COLUMN `contextid`, DROP COLUMN `ownersubject`;

ALTER TABLE `vaultsecrets` CHANGE COLUMN `contextid_bin` `contextid` binary(16) NOT NULL;

ALTER TABLE `vaultsecrets` CHANGE COLUMN `ownersubject_bin` `ownersubject` binary(16) NOT NULL;

CREATE UNIQUE INDEX `AK_vaultsecrets_context_name` ON `vaultsecrets` (`type`, `contextid`, `name`);

CREATE INDEX `IX_vaultsecrets_context_namespace` ON `vaultsecrets` (`type`, `contextid`, `namespace`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260905172658_AddVaultSecretTypes', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `managementauditevents` ADD `afterjson` longtext CHARACTER SET utf8mb4 NULL;

ALTER TABLE `managementauditevents` ADD `beforejson` longtext CHARACTER SET utf8mb4 NULL;

CREATE TABLE `trustedproxyconfiguration` (
    `id` int NOT NULL,
    `networksjson` longtext CHARACTER SET utf8mb4 NOT NULL,
    `forwardlimit` int NULL,
    `revision` varchar(36) CHARACTER SET utf8mb4 NOT NULL,
    `updatedatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_trustedproxyconfiguration` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

INSERT INTO `trustedproxyconfiguration` (`id`, `forwardlimit`, `networksjson`, `revision`, `updatedatutc`)
VALUES (1, NULL, '[]', 'initial', TIMESTAMP '1970-01-01 00:00:00');

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260910131719_AddTrustedProxyConfiguration', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `dcrinitialaccesstokens` (
    `id` char(36) COLLATE ascii_general_ci NOT NULL,
    `label` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `tokenhash` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `tokenhint` varchar(12) CHARACTER SET utf8mb4 NOT NULL,
    `issuedby` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `expiresatutc` datetime(6) NOT NULL,
    `singleuse` tinyint(1) NOT NULL,
    `registrationcount` int NOT NULL,
    `lastusedatutc` datetime(6) NULL,
    `revokedatutc` datetime(6) NULL,
    `revokedby` varchar(255) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_dcrinitialaccesstokens` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_dcrinitialaccesstokens_expiresatutc` ON `dcrinitialaccesstokens` (`expiresatutc`);

CREATE UNIQUE INDEX `IX_dcrinitialaccesstokens_tokenhash` ON `dcrinitialaccesstokens` (`tokenhash`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260914012253_AddDcrInitialAccessTokens', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `dcrinitialaccesstokens` ADD `allowedgranttypesjson` varchar(2048) CHARACTER SET utf8mb4 NULL;

ALTER TABLE `dcrinitialaccesstokens` ADD `allowedscopesjson` varchar(2048) CHARACTER SET utf8mb4 NULL;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20260914151128_AddDcrInitialAccessTokenPolicy', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `systemusers` (
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `createdby` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `correlationid` varchar(64) CHARACTER SET utf8mb4 NULL,
    `disabledatutc` datetime(6) NULL,
    `disabledby` varchar(255) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_systemusers` PRIMARY KEY (`userid`),
    CONSTRAINT `FK_systemusers_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE TABLE `systemuserenrollments` (
    `id` char(36) COLLATE ascii_general_ci NOT NULL,
    `userid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `clientid` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `label` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `codehash` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `codehint` varchar(12) CHARACTER SET utf8mb4 NOT NULL,
    `issuedby` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `createdatutc` datetime(6) NOT NULL,
    `expiresatutc` datetime(6) NOT NULL,
    `redeemedatutc` datetime(6) NULL,
    `authorizationid` varchar(100) CHARACTER SET utf8mb4 NULL,
    `revokedatutc` datetime(6) NULL,
    `revokedby` varchar(255) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_systemuserenrollments` PRIMARY KEY (`id`),
    CONSTRAINT `FK_systemuserenrollments_systemusers_userid` FOREIGN KEY (`userid`) REFERENCES `systemusers` (`userid`) ON DELETE CASCADE
) CHARACTER SET=utf8mb4;

CREATE UNIQUE INDEX `IX_systemuserenrollments_codehash` ON `systemuserenrollments` (`codehash`);

CREATE INDEX `IX_systemuserenrollments_userid` ON `systemuserenrollments` (`userid`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261021163537_AddSystemUsers', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `managementauditevents` ADD `expiresatutc` datetime(6) NULL;

CREATE INDEX `IX_managementauditevents_expiresatutc` ON `managementauditevents` (`expiresatutc`);

UPDATE `managementauditevents` SET `expiresatutc` = '9999-12-31 00:00:00' WHERE `reasoncode` = 'system_user_created';

INSERT INTO `managementauditevents` (`occurredatutc`, `operatorsubject`, `capability`, `resourcetype`, `resourceid`, `authorizationoutcome`, `operationoutcome`, `reasoncode`, `correlationid`, `expiresatutc`) SELECT s.`createdatutc`, s.`createdby`, 'identity.users.create', 'user', s.`userid`, 'allowed', 'succeeded', 'system_user_created', COALESCE(s.`correlationid`, 'migration-system-users'), '9999-12-31 00:00:00' FROM `systemusers` s WHERE NOT EXISTS (SELECT 1 FROM `managementauditevents` e WHERE e.`resourceid` = s.`userid` AND e.`reasoncode` = 'system_user_created');

UPDATE `users` u JOIN `systemusers` s ON s.`userid` = u.`id` SET u.`lockoutenabled` = 1, u.`lockoutend` = '9999-12-31 00:00:00' WHERE s.`disabledatutc` IS NOT NULL;

ALTER TABLE `systemuserenrollments` DROP FOREIGN KEY `FK_systemuserenrollments_systemusers_userid`;

DROP TABLE `systemusers`;

ALTER TABLE `systemuserenrollments` ADD CONSTRAINT `FK_systemuserenrollments_users_userid` FOREIGN KEY (`userid`) REFERENCES `users` (`id`) ON DELETE CASCADE;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261022140929_SystemUsersAsOrdinaryUsers', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `identityapplicationusagedaily` (
    `id` bigint NOT NULL AUTO_INCREMENT,
    `day` date NOT NULL,
    `node` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `clientid` varchar(255) CHARACTER SET utf8mb4 NOT NULL,
    `eventtype` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `endpointtype` varchar(64) CHARACTER SET utf8mb4 NOT NULL,
    `granttype` varchar(100) CHARACTER SET utf8mb4 NOT NULL,
    `outcome` varchar(32) CHARACTER SET utf8mb4 NOT NULL,
    `count` bigint NOT NULL,
    `lastoccurredatutc` datetime(6) NOT NULL,
    CONSTRAINT `PK_identityapplicationusagedaily` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE INDEX `IX_identityusagedaily_clientid_day` ON `identityapplicationusagedaily` (`clientid`, `day`);

CREATE UNIQUE INDEX `IX_identityusagedaily_key` ON `identityapplicationusagedaily` (`day`, `node`, `clientid`, `eventtype`, `endpointtype`, `granttype`, `outcome`);

INSERT INTO `identityapplicationusagedaily` (`day`, `node`, `clientid`, `eventtype`, `endpointtype`, `granttype`, `outcome`, `count`, `lastoccurredatutc`) SELECT DATE(`occurredatutc`), 'legacy', `clientid`, `eventtype`, `endpointtype`, COALESCE(`granttype`, ''), `outcome`, COUNT(*), MAX(`occurredatutc`) FROM `identityapplicationusageevents` GROUP BY DATE(`occurredatutc`), `clientid`, `eventtype`, `endpointtype`, COALESCE(`granttype`, ''), `outcome`;

DROP TABLE `identityapplicationusageevents`;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261022141619_AggregateUsageMetrics', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `identityapplicationusagedaily` DROP INDEX `IX_identityusagedaily_key`;

ALTER TABLE `identityapplicationusagedaily` ADD `userid` varchar(64) CHARACTER SET utf8mb4 NOT NULL DEFAULT '';

CREATE UNIQUE INDEX `IX_identityusagedaily_key` ON `identityapplicationusagedaily` (`day`, `node`, `clientid`, `eventtype`, `endpointtype`, `granttype`, `outcome`, `userid`);

CREATE INDEX `IX_identityusagedaily_userid_day` ON `identityapplicationusagedaily` (`userid`, `day`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261022144056_AddUserToUsageMetrics', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `oauthclientcredentials` DROP COLUMN `secrethint`;

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261022170606_DropClientCredentialSecretHint', '10.0.16');

COMMIT;

START TRANSACTION;
ALTER TABLE `users` DROP INDEX `EmailIndex`;

CREATE UNIQUE INDEX `EmailIndex` ON `users` (`normalizedemail`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261023124342_UniqueNormalizedEmail', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE TABLE `tokenmaintenance` (
    `id` int NOT NULL,
    `enabled` tinyint(1) NOT NULL,
    `retentiondays` int NOT NULL,
    `intervalminutes` int NOT NULL,
    `nextrunatutc` datetime(6) NOT NULL,
    `runrequested` tinyint(1) NOT NULL,
    `revision` varchar(36) CHARACTER SET utf8mb4 NOT NULL,
    `owner` varchar(128) CHARACTER SET utf8mb4 NULL,
    `leaseuntilutc` datetime(6) NULL,
    `currentrunid` varchar(36) CHARACTER SET utf8mb4 NULL,
    CONSTRAINT `PK_tokenmaintenance` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

CREATE TABLE `tokenmaintenanceruns` (
    `id` varchar(36) CHARACTER SET utf8mb4 NOT NULL,
    `startedatutc` datetime(6) NOT NULL,
    `finishedatutc` datetime(6) NULL,
    `status` varchar(24) CHARACTER SET utf8mb4 NOT NULL,
    `tokens` bigint NOT NULL,
    `authorizations` bigint NOT NULL,
    `owner` varchar(128) CHARACTER SET utf8mb4 NOT NULL,
    CONSTRAINT `PK_tokenmaintenanceruns` PRIMARY KEY (`id`)
) CHARACTER SET=utf8mb4;

INSERT INTO `tokenmaintenance` (`id`, `currentrunid`, `enabled`, `intervalminutes`, `leaseuntilutc`, `nextrunatutc`, `owner`, `retentiondays`, `revision`, `runrequested`)
VALUES (1, NULL, FALSE, 360, NULL, TIMESTAMP '1970-01-01 00:00:00', NULL, 30, 'initial', FALSE);

CREATE INDEX `IX_tokenmaintenanceruns_startedatutc` ON `tokenmaintenanceruns` (`startedatutc`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261024204655_AddTokenMaintenance', '10.0.16');

COMMIT;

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
VALUES ('20261209182452_AddAccountNotificationPreferences', '10.0.16');

COMMIT;

START TRANSACTION;
CREATE INDEX `IX_OpenIddictTokens_Subject_Status` ON `tokens` (`subject`, `status`);

INSERT INTO `__sufficit_identity_migrations` (`MigrationId`, `ProductVersion`)
VALUES ('20261229194008_AddTokenSubjectIndex', '10.0.16');

COMMIT;

