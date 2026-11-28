#!/bin/sh
# Synthetic, socket-only PostgreSQL proof. Run as root with local PostgreSQL 15.
set -eu
migration=$(realpath "${1:?pass the 0020 migration path}")
source_dir=''
if [ "$#" -ge 2 ]; then source_dir=$(realpath "$2"); fi
base=$(mktemp -d /tmp/artex-rls-check.XXXXXX)
case "$base" in /tmp/artex-rls-check.*) ;; *) exit 90 ;; esac
chown postgres:postgres "$base"
cd "$base"
cleanup() {
    runuser -u postgres -- /usr/lib/postgresql/15/bin/pg_ctl -D "$base/data" -m immediate stop >/dev/null 2>&1 || true
    case "$base" in /tmp/artex-rls-check.*) rm -rf -- "$base" ;; esac
}
trap cleanup EXIT HUP INT TERM
runuser -u postgres -- /usr/lib/postgresql/15/bin/initdb -A trust -D "$base/data" --no-instructions >/dev/null
runuser -u postgres -- /usr/lib/postgresql/15/bin/pg_ctl -D "$base/data" \
    -o "-c listen_addresses= -c unix_socket_directories=$base -p 55492" -w start >/dev/null
psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q <<'SQL'
CREATE TABLE tasks(id bigint PRIMARY KEY, deleted_at timestamptz, description text);
CREATE TABLE campaign_network_rules(id bigint PRIMARY KEY, task_id bigint, effect text);
CREATE TABLE campaign_network_rule_revocations(rule_id bigint PRIMARY KEY, reason text);
CREATE TABLE campaign_network_denials(id bigserial PRIMARY KEY, campaign_id bigint, target text);
REVOKE TEMP ON DATABASE postgres FROM PUBLIC;
INSERT INTO tasks VALUES(1,NULL,'one'),(2,NULL,'two');
INSERT INTO campaign_network_rules VALUES(11,1,'allow'),(22,2,'allow');
INSERT INTO campaign_network_rule_revocations VALUES(11,'one'),(22,'two');
CREATE ROLE artex_gateway_1 LOGIN;
CREATE ROLE artex_gateway_2 LOGIN;
CREATE ROLE artex_app LOGIN;
GRANT USAGE ON SCHEMA public TO artex_gateway_1;
GRANT USAGE ON SCHEMA public TO artex_gateway_2,artex_app;
GRANT SELECT(id,deleted_at) ON tasks TO artex_gateway_1;
GRANT SELECT(id,deleted_at) ON tasks TO artex_gateway_2;
GRANT SELECT ON tasks TO artex_app;
GRANT SELECT ON campaign_network_rules,campaign_network_rule_revocations TO artex_gateway_1;
GRANT SELECT ON campaign_network_rules,campaign_network_rule_revocations TO artex_gateway_2,artex_app;
GRANT INSERT ON campaign_network_denials TO artex_gateway_1;
GRANT INSERT ON campaign_network_denials TO artex_gateway_2,artex_app;
GRANT USAGE ON SEQUENCE campaign_network_denials_id_seq TO artex_gateway_1;
GRANT USAGE ON SEQUENCE campaign_network_denials_id_seq TO artex_gateway_2,artex_app;
SQL
psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q -f "$migration"
result=$(psql -X -qAt -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres \
    -c 'SET ROLE artex_gateway_1; SELECT (SELECT id FROM tasks),(SELECT id FROM campaign_network_rules),(SELECT rule_id FROM campaign_network_rule_revocations);')
test "$result" = '1|11|11'
result=$(psql -X -qAt -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres \
    -c "SET ROLE artex_gateway_1; SELECT has_database_privilege(current_user,current_database(),'TEMP'), EXISTS (SELECT 1 FROM pg_namespace n WHERE has_schema_privilege(current_user,n.oid,'CREATE')); ")
test "$result" = 'f|f'
result=$(psql -X -qAt -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres \
    -c 'SET ROLE artex_gateway_2; SELECT (SELECT id FROM tasks),(SELECT id FROM campaign_network_rules),(SELECT rule_id FROM campaign_network_rule_revocations);')
test "$result" = '2|22|22'
result=$(psql -X -qAt -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres \
    -c 'SET ROLE artex_app; SELECT (SELECT count(*) FROM tasks),(SELECT count(*) FROM campaign_network_rules),(SELECT count(*) FROM campaign_network_rule_revocations);')
test "$result" = '2|2|2'
psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q \
    -c "SET ROLE artex_gateway_1; INSERT INTO campaign_network_denials(campaign_id,target) VALUES(1,'allowed');"
if psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q \
    -c "SET ROLE artex_gateway_1; INSERT INTO campaign_network_denials(campaign_id,target) VALUES(2,'forbidden');" >/dev/null 2>&1; then
    echo 'cross-campaign denial write was accepted' >&2
    exit 1
fi
if psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q \
    -c 'SET ROLE artex_gateway_1; SELECT description FROM tasks;' >/dev/null 2>&1; then
    echo 'broad task read was accepted' >&2
    exit 1
fi
echo 'isolated campaign RLS probes passed'
if [ -n "$source_dir" ]; then
    cd "$source_dir"
    ARTEX_PG_DSN="postgres://postgres@localhost/artex_rls?host=$base&port=55492&sslmode=disable" \
        GOPROXY=off GOSUMDB=off go test -race -v ./db \
        -run 'Test(CampaignNetworkRulesMigrationPreservesPriorData|DirectIntentMigrationDefaultsToPeerOnly|OpenRecordsEmbeddedMigrations|OpenMigratesFreshDatabase|ConvertMainChatBridgeLineagePreservesData)$' \
        -count=1 -timeout=180s
    psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q \
        -c 'CREATE DATABASE artex_gateway_role_test'
    psql -X -v ON_ERROR_STOP=1 -h "$base" -p 55492 -U postgres -d postgres -q \
        -c 'REVOKE TEMP ON DATABASE artex_gateway_role_test FROM PUBLIC'
    ARTEX_GATEWAY_ROLE_TEST_DSN="postgres://postgres@localhost/artex_gateway_role_test?host=$base&port=55492&sslmode=disable" \
        GOPROXY=off GOSUMDB=off go test -race -v ./cmd/artex-campaign-gateway \
        -run '^Test(RestrictedCampaignRole|PrivateDSNRequiresOwnedRegularMode0400File)$' -count=1 -timeout=180s
fi
