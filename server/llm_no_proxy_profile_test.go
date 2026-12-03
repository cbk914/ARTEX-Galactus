package server

import "testing"

func TestSavedProfileReceivesStartupNoProxyPolicy(t *testing.T) {
	s := &Server{llmNoProxy: "127.0.0.1:1234"}
	cfg := s.profileConfig("openai", "local-model", "http://127.0.0.1:1234/v1", "", "socks5://127.0.0.1:9050")
	if cfg.Proxy != "socks5://127.0.0.1:9050" || cfg.NoProxy != "127.0.0.1:1234" {
		t.Fatalf("saved profile lost proxy routing policy: proxy=%q no_proxy=%q", cfg.Proxy, cfg.NoProxy)
	}
}
