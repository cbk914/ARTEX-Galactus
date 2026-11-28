# ARTEX-Galactus integration plan

Status: local planning baseline, 2026-11-28. No deployment or remote publication.

## Baseline
- Authoritative fork: `cbk914/ARTEX-Galactus` (renamed from the request's `cbk914/ARTEX`).
- Integration worktree: `X:\Github\ARTEX-Galactus\integration`, branch `codex/galactus-integration`, starting at security commit `4db123ff36aa0325b05fd333c98f74d892db5f93`.
- Operational ARTEX/PostgreSQL containers and named volumes were inspected read-only. Operational schema migration 14 was observed during the earlier read-only audit; current operational schema was not rechecked in this batch. Source now contains migration 18. No migration or deployment was run.
- Security branch and fork main each have 122 unique commits since `3cb06383fd99ffe7686abe1d375de11da7cfad54`. An initial trial merge was aborted because both branches assign migration 15 to different SQL files. The subsequent local merge preserves security migrations 15–17 and appends chat bridges as migration 18; it fails closed on a database that already applied the main-branch version 15. Merge-tree also found conflicts in `agent/mainagent.go`, `db/migrate_test.go`, and `web/src/components/transcript.tsx`. The three content conflicts were resolved locally, retaining the task-scoped shell and private evidence rendering. A conversion for databases already on the main-branch migration-15 lineage remains open; do not deploy this branch to those databases.
- Source versions: Go 1.26.11, Norma v0.4.11, frontend package 2.2.0. Runtime image version was not established.
- Existing security remediation remains open; see `docs/security/REGRESSION-MATRIX.md`. ARTEX-001 and ARTEX-005 are not closed.

## Sequence
1. Record pinned sources, license boundaries, existing equivalents, privacy data flows and baseline tests.
2. Reconcile fork main with the security branch in this disposable worktree; preserve both sets of fixes and rerun tests.
3. Implement the P0 telemetry and network gate before enabling optional MCP components.
4. Port selected reporting and reliability features only after semantic comparison. Preserve English source/UI text and original attribution.
5. Package optional integrations with explicit activation and default-deny egress; validate offline before operator-controlled deployment.
6. Prepare local, focused commits and reviewable PR descriptions. Remote publication requires operator approval.

No third-party code has been imported by this planning commit. Each later feature needs a source pin, license review, security review, tests and rollback notes.
