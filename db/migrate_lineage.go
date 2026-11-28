package db

import (
	"context"
	"database/sql"
	"fmt"
)

// InspectMainChatBridgeLineage checks whether a database can be converted from
// fork/main's migration 15 without changing it. It does not create a database.
func InspectMainChatBridgeLineage(ctx context.Context, dsn string) error {
	return withMainChatBridgeLineage(ctx, dsn, false)
}

// ConvertMainChatBridgeLineage moves the exact fork/main chat-bridge migration
// identity from 15 to 18 and applies the security migrations 15-17 atomically.
// It is an explicit maintenance operation; Open never calls it automatically.
func ConvertMainChatBridgeLineage(ctx context.Context, dsn string) error {
	return withMainChatBridgeLineage(ctx, dsn, true)
}

type migrationReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func withMainChatBridgeLineage(ctx context.Context, dsn string, apply bool) error {
	if dsn == "" {
		return fmt.Errorf("PostgreSQL DSN is required")
	}
	migrations, err := loadMigrations(migrationsFS())
	if err != nil {
		return err
	}
	byVersion := make(map[int]migration, len(migrations))
	for _, m := range migrations {
		byVersion[m.version] = m
	}
	for version := 1; version <= 18; version++ {
		if _, ok := byVersion[version]; !ok {
			return fmt.Errorf("converter is missing migration %04d", version)
		}
	}
	bridge := byVersion[18]
	if bridge.name != "0018_chat_bridges.sql" || byVersion[15].name != "0015_session_revocations.sql" {
		return fmt.Errorf("converter migration identities differ from reviewed lineage")
	}
	connection, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := connection.PingContext(ctx); err != nil {
		return fmt.Errorf("connect to existing PostgreSQL database: %w", err)
	}
	return withSchemaMigrationLock(ctx, connection, func(conn *sql.Conn) error {
		if !apply {
			return inspectMainChatBridgeLineage(ctx, conn, byVersion)
		}
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback() //nolint:errcheck // no-op after Commit
		if _, err := tx.ExecContext(ctx, `LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE`); err != nil {
			return fmt.Errorf("lock migration ledger: %w", err)
		}
		if err := inspectMainChatBridgeLineage(ctx, tx, byVersion); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE schema_migrations SET version=18, name=$1, checksum=$2 WHERE version=15`, bridge.name, bridge.checksum); err != nil {
			return fmt.Errorf("move chat-bridge migration identity: %w", err)
		}
		for version := 15; version <= 17; version++ {
			m := byVersion[version]
			if _, err := tx.ExecContext(ctx, m.sql); err != nil {
				return fmt.Errorf("apply migration %04d: %w", version, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)`, version, m.name, m.checksum); err != nil {
				return fmt.Errorf("record migration %04d: %w", version, err)
			}
		}
		return tx.Commit()
	})
}

func inspectMainChatBridgeLineage(ctx context.Context, db migrationReader, expected map[int]migration) error {
	rows, err := db.QueryContext(ctx, `SELECT version, COALESCE(name,''), COALESCE(checksum,'') FROM schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read migration ledger: %w", err)
	}
	defer rows.Close()
	seen := make(map[int]bool, 15)
	for rows.Next() {
		var version int
		var name, checksum string
		if err := rows.Scan(&version, &name, &checksum); err != nil {
			return fmt.Errorf("read migration ledger: %w", err)
		}
		if version < 1 || version > 15 || seen[version] {
			return fmt.Errorf("database has unsupported migration lineage")
		}
		seen[version] = true
		want := expected[version]
		if version == 15 {
			want.name = "0015_chat_bridges.sql"
			want.checksum = expected[18].checksum
		}
		if name != want.name || checksum != want.checksum {
			return fmt.Errorf("migration %04d does not match the reviewed fork/main lineage", version)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read migration ledger: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close migration ledger: %w", err)
	}
	if len(seen) != 15 {
		return fmt.Errorf("database does not have the complete fork/main migration lineage")
	}
	for version := 1; version <= 15; version++ {
		if !seen[version] {
			return fmt.Errorf("database is missing migration %04d", version)
		}
	}
	columns, err := db.QueryContext(ctx, `SELECT id, kind, enabled, config, allowed_chats, poll_offset, config_version, created_at, updated_at FROM public.chat_bridges LIMIT 0`)
	if err != nil {
		return fmt.Errorf("chat bridge schema does not match the reviewed migration: %w", err)
	}
	return columns.Close()
}
