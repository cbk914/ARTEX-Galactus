# Upgrade and migration-lineage note

Status: local source and disposable-database validation only. No operational upgrade has been performed.

The integration branch combines the security branch with fork main. The security branch assigned migration 15 to session revocations, 16 to campaign network rules, and 17 to direct-IP intent. Fork main independently assigned version 15 to chat bridges. This branch preserves the security migration identities and installs chat bridges as migration 18. The original fork/main chat-bridge SQL bytes and integration migration 18 bytes were verified identical.

db.Open still refuses a fork/main database already at alternate migration 15. The explicit artex-lineage-convert command accepts only an exact 1–15 fork/main migration ledger, including migration names and checksums, and the reviewed chat-bridge columns. It moves the chat-bridge ledger identity to 18 and applies migrations 15–17 in one PostgreSQL transaction. Failure rolls back the whole conversion. It does not run during application startup.

## Operator procedure for an alternate migration-15 database

1. Schedule maintenance and stop all application writers. Record the deployed image digest, database identity, migration ledger, and volume identities. Preserve the data, keys, skills and PostgreSQL volumes.
2. Take a consistent, complete pg_dump -Fc backup of the target database. Restore it into an isolated test database and confirm the restored data and migration ledger. Retain the original archive and its SHA-256 digest. This command checks file presence and SHA-256, but cannot prove completeness or restorable content.
3. Rehearse the same converter and application image against the isolated restore. Verify data, chat bridge configuration, sessions, and campaign isolation. Prepare an image plus matching pre-upgrade database restore procedure; image-only rollback is unsafe after schema changes.
4. Set ARTEX_PG_DSN to an explicit PostgreSQL URL with the target database in its path. Run go run ./cmd/artex-lineage-convert without arguments for read-only preflight. It must report the exact fork/main lineage.
5. During maintenance, with writers still stopped, run:

       go run ./cmd/artex-lineage-convert --apply --expected-database artex --backup-file /secure/path/pre-upgrade.dump --backup-sha256 <64-hex-digest>

   Replace the example database name and paths with the verified target. Do not put the DSN in shell history or logs. The command prints no DSN or credentials.
6. Verify the 18 migration rows and application behavior before reopening writers. Keep the backup until the rollback window closes.

The read-only operational check on 2026-11-28 found schema version 14; no conversion was needed or executed there. A disposable PostgreSQL database verified fail-closed opening, preflight, conversion, preserved synthetic task and chat-bridge data, original migration timestamp, repeated-apply refusal, altered-ledger refusal and transactional rollback on forced DDL failure. No operational data or volumes were migrated. Do not rewrite schema_migrations manually.
