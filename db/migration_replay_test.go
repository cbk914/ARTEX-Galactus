package db

import "testing"

// dropReplayedPolicies removes the row-level security policies of migration
// 0032 before a test replays migrations from an earlier version. CREATE POLICY
// has no IF NOT EXISTS, and 0032 is published (its checksum is recorded), so the
// migration cannot change: the replaying tests clear what it creates instead,
// as they drop the columns of the migration they test.
func dropReplayedPolicies(t *testing.T, d *DB) {
	t.Helper()
	for _, st := range []string{
		`DROP POLICY IF EXISTS campaign_gateway_tasks ON tasks`,
		`DROP POLICY IF EXISTS campaign_gateway_rules ON campaign_network_rules`,
		`DROP POLICY IF EXISTS campaign_gateway_revocations ON campaign_network_rule_revocations`,
		`DROP POLICY IF EXISTS campaign_gateway_denials ON campaign_network_denials`,
	} {
		if _, err := d.Exec(st); err != nil {
			t.Fatalf("drop replayed policy (%s): %v", st, err)
		}
	}
}
