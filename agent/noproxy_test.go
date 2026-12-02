package agent

import (
	"net/http"
	"net/url"
	"os"
	"testing"
)

func TestParseNoProxyEntries(t *testing.T) {
	rules := parseNoProxy("host.docker.internal, host.docker.internal:1234 , .example.com, *.corp.example, 10.0.0.0/8, 127.0.0.1")
	cases := []struct {
		raw  string
		want bool
	}{
		{"http://host.docker.internal:1234/v1", true},
		{"http://host.docker.internal:4321/v1", true},
		{"https://HOST.DOCKER.INTERNAL:1234/v1", true},
		{"http://other.host:1234/v1", false},
		{"http://example.com/v1", true},
		{"http://api.example.com/v1", true},
		{"http://notexample.com/v1", false},
		{"http://svc.corp.example/v1", true},
		{"http://10.1.2.3:8080/v1", true},
		{"http://11.1.2.3:8080/v1", false},
		{"http://127.0.0.1:1234/v1", true},
		{"http://128.0.0.1:1234/v1", false},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", c.raw, err)
		}
		if got := rules.bypass(u); got != c.want {
			t.Errorf("bypass(%q) = %v, want %v", c.raw, got, c.want)
		}
	}
}

func TestParseNoProxyHostPortIsExact(t *testing.T) {
	rules := parseNoProxy("host.docker.internal:1234")
	u, _ := url.Parse("http://host.docker.internal:1234/v1")
	if !rules.bypass(u) {
		t.Error("host:port entry must bypass its exact host and port")
	}
	u2, _ := url.Parse("http://host.docker.internal:4321/v1")
	if rules.bypass(u2) {
		t.Error("host:port entry must not bypass another port")
	}
}

func TestParseNoProxyDefaultPortMatches(t *testing.T) {
	rules := parseNoProxy("host.docker.internal:443")
	u, _ := url.Parse("https://host.docker.internal/v1")
	if !rules.bypass(u) {
		t.Error("an https URL without an explicit port must match the 443 entry")
	}
}

func TestParseNoProxyWildcard(t *testing.T) {
	rules := parseNoProxy("*")
	u, _ := url.Parse("https://api.example.org/v1")
	if !rules.bypass(u) {
		t.Error("* must bypass every destination")
	}
}

func TestParseNoProxyEmptyListMatchesNothing(t *testing.T) {
	rules := parseNoProxy("")
	u, _ := url.Parse("http://host.docker.internal:1234/v1")
	if rules.bypass(u) {
		t.Error("an empty list must not bypass anything")
	}
}

func TestParseNoProxyIgnoresMalformedEntries(t *testing.T) {
	rules := parseNoProxy(";;, ,host.docker.internal")
	u, _ := url.Parse("http://host.docker.internal:1234/v1")
	if !rules.bypass(u) {
		t.Error("a malformed separator must not discard the valid entries")
	}
}

func TestQuotaAwareHTTPClientBypassesProxy(t *testing.T) {
	proxyURL, err := url.Parse("socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("parse proxy: %v", err)
	}
	client, err := quotaAwareHTTPClient(proxyURL.String(), "host.docker.internal", "", "")
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient: %v", err)
	}
	transport, ok := client.Transport.(quotaAwareTransport)
	if !ok {
		t.Fatalf("unexpected transport %T", client.Transport)
	}
	base, ok := transport.base.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected base transport %T", transport.base)
	}
	if base.Proxy == nil {
		t.Fatal("the proxy function must be set")
	}
	bypassed, _ := url.Parse("http://host.docker.internal:1234/v1")
	got, err := base.Proxy(&http.Request{URL: bypassed})
	if err != nil {
		t.Fatalf("proxy func: %v", err)
	}
	if got != nil {
		t.Errorf("bypassed destination must not use the proxy, got %v", got)
	}
	proxied, _ := url.Parse("https://api.openai.com/v1")
	got, err = base.Proxy(&http.Request{URL: proxied})
	if err != nil {
		t.Fatalf("proxy func: %v", err)
	}
	if got == nil || got.String() != proxyURL.String() {
		t.Errorf("other destinations must use the proxy, got %v", got)
	}
}

func TestQuotaAwareHTTPClientWithoutProxyIsDirect(t *testing.T) {
	client, err := quotaAwareHTTPClient("", "host.docker.internal", "", "")
	if err != nil {
		t.Fatalf("quotaAwareHTTPClient: %v", err)
	}
	transport := client.Transport.(quotaAwareTransport)
	base := transport.base.(*http.Transport)
	if base.Proxy != nil {
		t.Error("an empty proxy must stay direct")
	}
}

func TestFromEnvReadsNoProxy(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_API_KEY", "sk-test")
	t.Setenv("ARTEX_LLM_PROXY", "socks5://127.0.0.1:9050")
	t.Setenv("ARTEX_LLM_NO_PROXY", "host.docker.internal")
	cfg, ok := FromEnv()
	if !ok {
		t.Fatal("the env config must be usable")
	}
	if cfg.NoProxy != "host.docker.internal" {
		t.Errorf("NoProxy = %q, want %q", cfg.NoProxy, "host.docker.internal")
	}
	if os.Getenv("ARTEX_LLM_NO_PROXY") == "" {
		t.Error("the environment must still hold the value")
	}
}
