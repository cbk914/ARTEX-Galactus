// Command unixfixture runs a static, synthetic campaign gateway for disposable tests.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/netip"
	"os/signal"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/networkgateway"
	"github.com/Autumn-27/artex/networkpolicy"
)

type fixtureSource struct {
	campaign int64
	rules    []networkpolicy.Rule
}

func (s fixtureSource) LoadCampaignNetworkRules(_ context.Context, campaign int64) ([]networkpolicy.Rule, error) {
	if campaign != s.campaign {
		return nil, networkpolicy.ErrDenied
	}
	return s.rules, nil
}

type fixtureResolver struct {
	host string
	peer netip.Addr
}

func (r fixtureResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host != r.host {
		return nil, networkpolicy.ErrDenied
	}
	return []netip.Addr{r.peer}, nil
}

func main() {
	socket := flag.String("socket", "/run/artex-gateway/gateway.sock", "private Unix socket")
	host := flag.String("hostname", "target.test", "synthetic authorized hostname")
	peerText := flag.String("peer-ip", "", "synthetic target IP")
	campaign := flag.Int64("campaign", 71, "synthetic campaign ID")
	port := flag.Int("port", 18080, "synthetic target port")
	flag.Parse()
	peer, err := netip.ParseAddr(*peerText)
	if err != nil || !peer.IsValid() || peer.Zone() != "" || *campaign <= 0 || *port < 1 || *port > 65535 {
		log.Fatal("invalid synthetic gateway configuration")
	}
	peer = peer.Unmap()
	expires := time.Now().Add(time.Hour)
	rules := []networkpolicy.Rule{
		{Effect: "allow", TargetKind: "hostname", TargetValue: *host, Protocol: "tcp", PortStart: *port, PortEnd: *port, ExpiresAt: expires},
		{Effect: "allow", TargetKind: "ip", TargetValue: peer.String(), Protocol: "tcp", PortStart: *port, PortEnd: *port, ExpiresAt: expires},
	}
	audit := func(_ context.Context, denial networkpolicy.Denial) error {
		log.Printf("denied campaign=%d reason=%s", denial.CampaignID, denial.Reason)
		return nil
	}
	gate, err := networkpolicy.New(fixtureSource{*campaign, rules}, fixtureResolver{*host, peer}, &net.Dialer{Timeout: 3 * time.Second}, audit)
	if err != nil {
		log.Fatal(err)
	}
	gateway, err := networkgateway.New(*campaign, gate, audit, networkgateway.Limits{MaxDuration: 10 * time.Second})
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := networkgateway.ServeUnix(ctx, *socket, gateway); err != nil {
		log.Fatal(err)
	}
}
