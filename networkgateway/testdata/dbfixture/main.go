// Command dbfixture exercises database-backed policy in disposable local tests.
// It is not an operational gateway or broker lifecycle controller.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/networkgateway"
	"github.com/Autumn-27/artex/networkpolicy"
)

func main() {
	action := flag.String("action", "serve", "serve, seed, revoke, audit or privileges")
	socket := flag.String("socket", "/run/artex-gateway/gateway.sock", "private gateway socket")
	campaign := flag.Int64("campaign", 0, "synthetic task ID")
	peerText := flag.String("peer-ip", "", "synthetic target peer")
	ruleID := flag.Int64("rule", 0, "synthetic hostname rule ID")
	flag.Parse()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		log.Fatal("disposable PostgreSQL DSN is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch *action {
	case "seed":
		peer, err := netip.ParseAddr(*peerText)
		if err != nil || !peer.IsValid() || peer.Zone() != "" {
			log.Fatal("invalid synthetic peer")
		}
		store, err := db.Open(dsn)
		if err != nil {
			log.Fatal("disposable database setup failed: ", err)
		}
		defer store.Close()
		task, err := store.CreateTaskWithOptions("synthetic gateway policy", "local fixture", db.TaskCreateOptions{})
		if err != nil {
			log.Fatal("synthetic task creation failed: ", err)
		}
		expires := time.Now().Add(time.Hour)
		host, err := store.RecordCampaignNetworkRule(ctx, task.ID, "fixture-operator", db.CampaignNetworkRuleInput{
			Effect: "allow", TargetKind: "hostname", TargetValue: "target.test", Protocol: "tcp",
			PortStart: 18080, PortEnd: 18080, ExpiresAt: expires, Reason: "synthetic target",
		})
		if err != nil {
			log.Fatal("synthetic hostname approval failed: ", err)
		}
		_, err = store.RecordCampaignNetworkRule(ctx, task.ID, "fixture-operator", db.CampaignNetworkRuleInput{
			Effect: "allow", TargetKind: "ip", TargetValue: peer.Unmap().String(), Protocol: "tcp",
			PortStart: 18080, PortEnd: 18080, ExpiresAt: expires, Reason: "synthetic peer pin",
		})
		if err != nil {
			log.Fatal("synthetic peer approval failed: ", err)
		}
		fmt.Printf("%d %d\n", task.ID, host.ID)
	case "revoke":
		if *campaign <= 0 || *ruleID <= 0 {
			log.Fatal("synthetic campaign and rule required")
		}
		store := openExisting(ctx, dsn)
		defer store.Close()
		if err := store.RevokeCampaignNetworkRule(ctx, *campaign, *ruleID, "fixture-operator", "synthetic revocation"); err != nil {
			log.Fatal("synthetic revocation failed: ", err)
		}
		fmt.Println("REVOKED")
	case "audit":
		if *campaign <= 0 {
			log.Fatal("synthetic campaign required")
		}
		store := openExisting(ctx, dsn)
		defer store.Close()
		var count int
		if err := store.QueryRowContext(ctx, `SELECT count(*) FROM campaign_network_denials
WHERE campaign_id=$1 AND reason='hostname-not-authorized' AND target='target.test:18080'`, *campaign).Scan(&count); err != nil {
			log.Fatal("synthetic audit read failed: ", err)
		}
		fmt.Println(count)
	case "privileges":
		if *campaign <= 0 {
			log.Fatal("synthetic campaign required")
		}
		store := openExisting(ctx, dsn)
		defer store.Close()
		var taskIDRead, taskDeletionRead, taskBroadRead, ruleRead, revocationRead, denialInsert, sequenceUse bool
		var credentialRead, ruleWrite, denialRead, denialWrite, campaignRole, rowSecurity, schemaWrite bool
		if err := store.QueryRowContext(ctx, `SELECT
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
has_table_privilege(current_user,'task_credentials','SELECT'),
has_table_privilege(current_user,'campaign_network_rules','INSERT'),
has_table_privilege(current_user,'campaign_network_denials','SELECT'),
has_table_privilege(current_user,'campaign_network_denials','UPDATE'),
has_database_privilege(current_user,current_database(),'CREATE') OR
    has_database_privilege(current_user,current_database(),'TEMP') OR
    EXISTS (SELECT 1 FROM pg_namespace n
            WHERE has_schema_privilege(current_user,n.oid,'CREATE'))`, fmt.Sprintf("artex_gateway_%d", *campaign)).Scan(
			&campaignRole, &rowSecurity,
			&taskIDRead, &taskDeletionRead, &taskBroadRead, &ruleRead, &revocationRead, &denialInsert, &sequenceUse,
			&credentialRead, &ruleWrite, &denialRead, &denialWrite, &schemaWrite); err != nil {
			log.Fatal("synthetic gateway privilege check failed: ", err)
		}
		if !campaignRole || !rowSecurity || !taskIDRead || !taskDeletionRead || taskBroadRead || !ruleRead || !revocationRead || !denialInsert || !sequenceUse ||
			credentialRead || ruleWrite || denialRead || denialWrite || schemaWrite {
			log.Fatal("synthetic gateway role has missing or excessive privileges")
		}
		fmt.Println("ROLE_OK")
	case "serve":
		if *campaign <= 0 {
			log.Fatal("synthetic campaign required")
		}
		store := openExisting(ctx, dsn)
		defer store.Close()
		if _, err := store.LoadCampaignNetworkRules(ctx, *campaign); err != nil {
			log.Fatal("synthetic policy unavailable: ", err)
		}
		gate, err := networkpolicy.New(store, net.DefaultResolver, &net.Dialer{Timeout: 3 * time.Second}, store.RecordCampaignNetworkDenial)
		if err != nil {
			log.Fatal(err)
		}
		gateway, err := networkgateway.New(*campaign, gate, store.RecordCampaignNetworkDenial, networkgateway.Limits{MaxDuration: 10 * time.Second})
		if err != nil {
			log.Fatal(err)
		}
		if err := networkgateway.ServeUnix(ctx, *socket, gateway); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("invalid fixture action")
	}
}

// openExisting does not migrate or seed when the gateway reads live decisions.
func openExisting(ctx context.Context, dsn string) *db.DB {
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Fatal("disposable database connection failed: ", err)
	}
	if err := conn.PingContext(ctx); err != nil {
		conn.Close()
		log.Fatal("disposable database unavailable: ", err)
	}
	return &db.DB{DB: conn}
}
