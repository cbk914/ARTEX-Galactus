# Upgrade and migration-lineage note

Status: source-only design note. No operational upgrade has been performed.

The integration branch at merge commit `423db1c4c95f9e939c413d9797f34bf9a211184d` combines the security branch with fork main. The security branch assigned migration 15 to `0015_session_revocations.sql`, 16 to `0016_campaign_network_rules.sql`, and 17 to `0017_network_direct_ip_intent.sql`. Fork main independently assigned version 15 to `0015_chat_bridges.sql`. This branch preserves the security migration identities and installs chat bridges as `0018_chat_bridges.sql`.

The read-only operational check on 2026-11-28 found schema version 14. A disposable PostgreSQL run of `go test ./db` passed with the merged 1–18 migration sequence. No operational data or volumes were migrated. A database already carrying fork main's alternate version-15 record is **not upgrade-compatible yet**: the migration engine rejects its file identity before applying later migrations. `TestMainMigration15LineageFailsClosed` confirms the refusal while retaining a synthetic task and the 15-row migration ledger.

Before an operational upgrade, take a verified database backup and preserve the data, keys and skills volumes; inventory the exact deployed image and schema ledger; rehearse the upgrade and restore on an isolated copy; validate browser sessions and campaign isolation; and establish a tested rollback image plus matching pre-upgrade database snapshot. An image-only rollback after new migrations is not safe. Do not rewrite `schema_migrations` manually to bypass the lineage check.

A tested conversion for installations already on fork main's migration 15 is outstanding. Until then, such installations must remain on their current version.
