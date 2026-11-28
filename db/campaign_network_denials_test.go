package db

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/networkgateway"
	"github.com/Autumn-27/artex/networkpolicy"
)

func TestCampaignNetworkDenialAudit(t *testing.T) {
	dsn := scratchDSN(t, "networkdenials")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	denial := networkpolicy.Denial{CampaignID: 71, Network: "tcp", Target: "target.test:18080", Reason: "not-authorized"}
	if err := d.RecordCampaignNetworkDenial(ctx, denial); err != nil {
		t.Fatal(err)
	}
	var campaignID int64
	var network, target, reason string
	if err := d.QueryRow(`SELECT campaign_id,network,target,reason FROM campaign_network_denials`).Scan(
		&campaignID, &network, &target, &reason); err != nil {
		t.Fatal(err)
	}
	if campaignID != denial.CampaignID || network != denial.Network || target != denial.Target || reason != denial.Reason {
		t.Fatalf("stored denial = %d %q %q %q", campaignID, network, target, reason)
	}
	if err := d.RecordCampaignNetworkDenial(ctx, networkpolicy.Denial{
		CampaignID: 71, Network: "tcp", Target: "<tunnel>", Reason: "tunnel-byte-limit",
	}); err != nil {
		t.Fatalf("gateway tunnel event was rejected: %v", err)
	}
	for _, invalid := range []networkpolicy.Denial{
		{CampaignID: 0, Network: "tcp", Target: "target.test:18080", Reason: "not-authorized"},
		{CampaignID: 71, Network: "tcp\nsecret", Target: "target.test:18080", Reason: "not-authorized"},
		{CampaignID: 71, Network: "tcp", Target: "target.test:18080\nsecret", Reason: "not-authorized"},
		{CampaignID: 71, Network: "tcp", Target: "Target.test:18080", Reason: "not-authorized"},
		{CampaignID: 71, Network: "tcp", Target: "target.test:18080", Reason: "secret\nvalue"},
		{CampaignID: 71, Network: "tcp", Target: "<untrusted-marker>", Reason: "not-authorized"},
	} {
		if err := d.RecordCampaignNetworkDenial(ctx, invalid); !errors.Is(err, ErrInvalidNetworkDenial) {
			t.Fatalf("invalid denial %+v was accepted: %v", invalid, err)
		}
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM campaign_network_denials`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("stored denial count = %d: %v", count, err)
	}
}

func TestCampaignNetworkGatePersistsDeniedConnection(t *testing.T) {
	dsn := scratchDSN(t, "gatedenial")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("synthetic denied target", "local fixture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := networkpolicy.New(d, net.DefaultResolver, &net.Dialer{}, d.RecordCampaignNetworkDenial)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := gate.Dial(context.Background(), task.ID, "tcp", "denied.test:443")
	if conn != nil || !errors.Is(err, networkpolicy.ErrDenied) {
		t.Fatalf("unapproved destination was not denied: %v %v", conn, err)
	}
	var campaignID int64
	var target, reason string
	if err := d.QueryRow(`SELECT campaign_id,target,reason FROM campaign_network_denials`).Scan(&campaignID, &target, &reason); err != nil {
		t.Fatal(err)
	}
	if campaignID != task.ID || target != "denied.test:443" || reason != "hostname-not-authorized" {
		t.Fatalf("stored gateway denial = %d %q %q", campaignID, target, reason)
	}
}

func TestCampaignGatewayPersistsPreflightRejection(t *testing.T) {
	dsn := scratchDSN(t, "gatewayrejection")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("synthetic gateway rejection", "local fixture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := networkpolicy.New(d, net.DefaultResolver, &net.Dialer{}, d.RecordCampaignNetworkDenial)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := networkgateway.New(task.ID, gate, d.RecordCampaignNetworkDenial, networkgateway.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://synthetic.test/", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unexpected gateway status: %d", response.Code)
	}
	var campaignID int64
	var target, reason string
	if err := d.QueryRow(`SELECT campaign_id,target,reason FROM campaign_network_denials`).Scan(&campaignID, &target, &reason); err != nil {
		t.Fatal(err)
	}
	if campaignID != task.ID || target != "<not-examined>" || reason != "unsupported-method" {
		t.Fatalf("stored gateway rejection = %d %q %q", campaignID, target, reason)
	}
}
