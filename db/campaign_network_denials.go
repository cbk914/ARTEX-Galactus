package db

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/networkpolicy"
)

var ErrInvalidNetworkDenial = errors.New("invalid campaign network denial")

// RecordCampaignNetworkDenial is a durable audit sink for a trusted gateway.
// It accepts only normalized destinations and stores no request content.
func (d *DB) RecordCampaignNetworkDenial(ctx context.Context, denial networkpolicy.Denial) error {
	if denial.CampaignID <= 0 || !validDenialNetwork(denial.Network) ||
		!validDenialTarget(denial.Target) || !validDenialReason(denial.Reason) {
		return ErrInvalidNetworkDenial
	}
	_, err := d.ExecContext(ctx, `INSERT INTO campaign_network_denials
(campaign_id,network,target,reason) VALUES ($1,$2,$3,$4)`,
		denial.CampaignID, denial.Network, denial.Target, denial.Reason)
	return err
}

func validDenialNetwork(value string) bool {
	return value == "tcp" || value == "udp" || value == "invalid"
}

func validDenialReason(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || char == '-') {
			return false
		}
	}
	return true
}

func validDenialTarget(value string) bool {
	if value == "<invalid>" || value == "<not-examined>" || value == "<tunnel>" {
		return true
	}
	if len(value) == 0 || len(value) > 262 || strings.ContainsAny(value, "\r\n\t") {
		return false
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return false
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Zone() == "" && address.Unmap().String() == host
	}
	normalized, err := networkpolicy.NormalizeTarget("hostname", host)
	return err == nil && normalized == host
}
