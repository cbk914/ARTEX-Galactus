//go:build linux

// Command artex-campaign-gateway serves one campaign's approved TCP egress.
// A trusted controller must bind its socket and provision a restricted role.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/netroute"
	"github.com/Autumn-27/artex/networkgateway"
	"github.com/Autumn-27/artex/networkpolicy"
)

func main() {
	campaignID := flag.Int64("campaign", 0, "campaign task ID supplied by the trusted controller")
	dsnFile := flag.String("dsn-file", "/run/artex-secrets/gateway-dsn", "private PostgreSQL credential file")
	socket := flag.String("socket", "/run/artex-gateway/gateway.sock", "private campaign gateway socket")
	flag.Parse()
	if flag.NArg() != 0 || *campaignID <= 0 || os.Geteuid() != 10001 {
		log.Fatal("invalid campaign gateway identity or arguments")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *campaignID, *dsnFile, *socket); err != nil {
		// Never log connection strings, database errors or policy contents.
		log.Fatal("campaign gateway unavailable")
	}
}

func privateDSN(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid credential path")
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		return "", errors.New("invalid credential directory")
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || dirStat.Uid != uint32(os.Geteuid()) {
		return "", errors.New("invalid credential directory owner")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 || info.Size() < 1 || info.Size() > 4096 {
		return "", errors.New("invalid credential file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return "", errors.New("invalid credential file owner")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", errors.New("cannot open credential directory")
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", errors.New("cannot open credential file")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", errors.New("credential file changed")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) < 1 || len(data) > 4096 {
		return "", errors.New("invalid credential contents")
	}
	dsn := strings.TrimSuffix(string(data), "\n")
	if dsn == "" || strings.IndexByte(dsn, 0) >= 0 || strings.ContainsAny(dsn, "\r\n") {
		return "", errors.New("invalid credential contents")
	}
	return dsn, nil
}

func serve(ctx context.Context, campaignID int64, dsnFile, socket string) error {
	dsn, err := privateDSN(dsnFile)
	if err != nil {
		return err
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return errors.New("database connection unavailable")
	}
	defer conn.Close()
	conn.SetMaxOpenConns(4)
	conn.SetMaxIdleConns(1)
	conn.SetConnMaxLifetime(5 * time.Minute)
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := conn.PingContext(checkCtx); err != nil {
		return errors.New("database unavailable")
	}
	if err := verifyRestrictedRole(checkCtx, conn, campaignID); err != nil {
		return err
	}
	var live bool
	if err := conn.QueryRowContext(checkCtx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, campaignID).Scan(&live); err != nil || !live {
		return errors.New("campaign task unavailable")
	}
	store := &db.DB{DB: conn}
	if _, err := store.LoadCampaignNetworkRules(checkCtx, campaignID); err != nil {
		return errors.New("campaign policy unavailable")
	}
	// netroute: through Tor in ARTEX_NETWORK_MODE=tor, direct otherwise.
	gate, err := networkpolicy.New(store, netroute.Resolver{}, netroute.Dialer{D: &net.Dialer{Timeout: 5 * time.Second}}, store.RecordCampaignNetworkDenial)
	if err != nil {
		return err
	}
	gateway, err := networkgateway.New(campaignID, gate, store.RecordCampaignNetworkDenial, networkgateway.Limits{})
	if err != nil {
		return err
	}
	return networkgateway.ServeUnix(ctx, socket, gateway)
}

func verifyRestrictedRole(ctx context.Context, conn *sql.DB, campaignID int64) error {
	var taskIDRead, taskDeletionRead, taskBroadRead, ruleRead, revocationRead, denialInsert, sequenceUse bool
	var credentialRead, policyWrite, denialRead, denialWrite, schemaWrite, campaignRole, rowSecurity bool
	err := conn.QueryRowContext(ctx, `SELECT
current_user=$1 AND NOT EXISTS (
    SELECT 1 FROM pg_roles r WHERE r.rolname=current_user AND (r.rolsuper OR r.rolbypassrls))
    AND NOT EXISTS (
    SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=current_user),
(SELECT count(*)=4 AND bool_and(c.relrowsecurity AND c.relowner<>(SELECT oid FROM pg_roles WHERE rolname=current_user))
 FROM pg_class c WHERE c.oid IN ('tasks'::regclass,'campaign_network_rules'::regclass,
    'campaign_network_rule_revocations'::regclass,'campaign_network_denials'::regclass)),
has_column_privilege(current_user,'tasks','id','SELECT'),
has_column_privilege(current_user,'tasks','deleted_at','SELECT'),
has_table_privilege(current_user,'tasks','SELECT') OR EXISTS (
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid='tasks'::regclass AND a.attnum>0 AND NOT a.attisdropped
      AND a.attname NOT IN ('id','deleted_at')
      AND has_column_privilege(current_user,'tasks',a.attname,'SELECT')),
has_table_privilege(current_user,'campaign_network_rules','SELECT'),
has_table_privilege(current_user,'campaign_network_rule_revocations','SELECT'),
has_table_privilege(current_user,'campaign_network_denials','INSERT'),
has_sequence_privilege(current_user,'campaign_network_denials_id_seq','USAGE'),
has_table_privilege(current_user,'task_credentials','SELECT') OR
    has_any_column_privilege(current_user,'task_credentials','SELECT'),
(has_table_privilege(current_user,'tasks','INSERT') OR
 has_table_privilege(current_user,'tasks','UPDATE') OR
 has_table_privilege(current_user,'tasks','DELETE') OR
 has_table_privilege(current_user,'campaign_network_rules','INSERT') OR
 has_table_privilege(current_user,'campaign_network_rules','UPDATE') OR
 has_table_privilege(current_user,'campaign_network_rules','DELETE') OR
 has_table_privilege(current_user,'campaign_network_rule_revocations','INSERT') OR
 has_table_privilege(current_user,'campaign_network_rule_revocations','UPDATE') OR
 has_table_privilege(current_user,'campaign_network_rule_revocations','DELETE')),
has_table_privilege(current_user,'campaign_network_denials','SELECT'),
has_table_privilege(current_user,'campaign_network_denials','UPDATE') OR
    has_table_privilege(current_user,'campaign_network_denials','DELETE'),
has_database_privilege(current_user,current_database(),'CREATE') OR
    has_database_privilege(current_user,current_database(),'TEMP') OR
    EXISTS (SELECT 1 FROM pg_namespace n
            WHERE has_schema_privilege(current_user,n.oid,'CREATE'))`, fmt.Sprintf("artex_gateway_%d", campaignID)).Scan(
		&campaignRole, &rowSecurity,
		&taskIDRead, &taskDeletionRead, &taskBroadRead, &ruleRead, &revocationRead, &denialInsert, &sequenceUse,
		&credentialRead, &policyWrite, &denialRead, &denialWrite, &schemaWrite)
	if err != nil || !campaignRole || !rowSecurity || !taskIDRead || !taskDeletionRead || taskBroadRead || !ruleRead || !revocationRead || !denialInsert || !sequenceUse ||
		credentialRead || policyWrite || denialRead || denialWrite || schemaWrite {
		return errors.New("campaign gateway database role violates restricted policy")
	}
	return nil
}
