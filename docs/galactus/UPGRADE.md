# Upgrade and migration-lineage note

Status: source reconciliation only. No operational database upgrade has been performed.

The reconciled migration chain uses the fork's chat-bridge migration at 0015, upstream migrations through 0026, session revocations at 0027, campaign network rules at 0028, direct-IP intent at 0029, the intercept summary at 0030, and the local gateway denial and RLS migrations at 0031 and 0032. Migration SQL bytes for the moved 0027-0029 files were unchanged.

The old `artex-lineage-convert` utility assumed chat bridges were migration 0018 and security migrations occupied 0015-0017. Those assumptions no longer hold, so the utility was removed. Do not run an older copy against this branch.

`db.Open` checks recorded migration names and checksums and refuses a database from a conflicting lineage before applying pending migrations. An operational upgrade requires a verified backup, a restored rehearsal database, an inspection of `schema_migrations`, and a lineage-specific conversion reviewed against the actual deployed state. Do not edit `schema_migrations` manually or promote this source merge to production based on a fresh-database test alone.

The read-only operational check on 2026-11-28 found schema version 14. This historical observation does not establish the current operational state.
