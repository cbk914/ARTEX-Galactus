package agent

import (
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ARTEX_LLM_NO_PROXY is the bypass list for the LLM proxy. Without it the
// proxy URL in ARTEX_LLM_PROXY captures EVERY LLM request, including the ones
// aimed at a local model server (LM Studio, Ollama) reached through a Docker
// hostname such as host.docker.internal: a SOCKS5/Tor proxy cannot route to a
// private address, so the request fails or leaks onto the Tor circuit.
//
// Each entry bypasses the proxy for that destination:
//
//	host            exact hostname, any port (host.docker.internal)
//	host:port       exact hostname and port (host.docker.internal:1234)
//	.domain         the domain and every subdomain (.example.com)
//	*.domain        same as .domain
//	10.0.0.0/8      CIDR block, matched against IP-literal destinations only
//	127.0.0.1       IP literal, matched exactly
//	*               every destination bypasses the proxy (proxy disabled)
//
// Entries are separated by commas, semicolons or whitespace. Matching is
// case-insensitive. An empty list keeps the historical behaviour: every
// request goes through the proxy.
const noProxyEnv = "ARTEX_LLM_NO_PROXY"

// noProxyRules is a parsed bypass list. The zero value matches nothing.
type noProxyRules struct {
	// all is set by a "*" entry: every destination bypasses the proxy.
	all bool
	// hosts holds exact hostnames, matched regardless of the port.
	hosts map[string]struct{}
	// hostPorts holds "host:port" entries, matched on both.
	hostPorts map[string]struct{}
	// suffixes holds ".domain" entries: the domain and its subdomains.
	suffixes []string
	// prefixes holds CIDR blocks and IP literals, matched against IP-literal
	// destinations (a hostname is never resolved to test it).
	prefixes []netip.Prefix
}

// parseNoProxy parses a bypass list. Malformed entries are ignored rather
// than failing the whole configuration: a typo must not take the proxy down.
func parseNoProxy(raw string) noProxyRules {
	rules := noProxyRules{
		hosts:     map[string]struct{}{},
		hostPorts: map[string]struct{}{},
	}
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	}) {
		entry := strings.ToLower(strings.TrimSpace(field))
		if entry == "" {
			continue
		}
		if entry == "*" {
			rules.all = true
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			rules.prefixes = append(rules.prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			rules.prefixes = append(rules.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		if host, port, err := net.SplitHostPort(entry); err == nil && host != "" && port != "" {
			rules.hostPorts[net.JoinHostPort(host, port)] = struct{}{}
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			entry = entry[1:]
		}
		if strings.HasPrefix(entry, ".") {
			rules.suffixes = append(rules.suffixes, entry)
			continue
		}
		rules.hosts[entry] = struct{}{}
	}
	return rules
}

// empty reports whether the list matches nothing at all.
func (r noProxyRules) empty() bool {
	return !r.all && len(r.hosts) == 0 && len(r.hostPorts) == 0 && len(r.suffixes) == 0 && len(r.prefixes) == 0
}

// bypass reports whether the destination must be reached directly instead of
// through the proxy.
func (r noProxyRules) bypass(u *url.URL) bool {
	if r.empty() || u == nil {
		return false
	}
	if r.all {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if _, ok := r.hostPorts[net.JoinHostPort(host, port)]; ok {
		return true
	}
	if _, ok := r.hosts[host]; ok {
		return true
	}
	for _, suffix := range r.suffixes {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return true
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		for _, prefix := range r.prefixes {
			if prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}
