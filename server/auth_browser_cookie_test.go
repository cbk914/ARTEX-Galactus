package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type sessionRevocationsStub struct {
	tokens    map[string]bool
	err       error
	revokeErr error
}

func (s *sessionRevocationsStub) IsSessionRevoked(token string) (bool, error) {
	return s.tokens[token], s.err
}

func TestSessionRevocationReadFailureFailsClosed(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: &sessionRevocationsStub{err: errors.New("database unavailable")}}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if s.sessionOK(token) {
		t.Fatal("session accepted when revocation store could not answer")
	}
	s.revocations = nil
	s.revocationRequired = true
	if s.sessionOK(token) {
		t.Fatal("session accepted without a required revocation store")
	}
}

func (s *sessionRevocationsStub) RevokeSession(token string, _ time.Time) error {
	if s.revokeErr != nil {
		return s.revokeErr
	}
	s.tokens[token] = true
	return nil
}

func TestNewSessionsHaveDistinctIdentifiers(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	key := s.jwtKey
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	first, err := s.issueSession(req, artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.issueSession(req, artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two new sessions shared a token")
	}
	for _, token := range []string{first, second} {
		claims, ok := parseSessionClaims(token, key)
		if !ok || claims.ID == "" || legacySessionID(claims.ID) {
			t.Fatal("new session lacks its random identifier")
		}
	}
}

func TestProxyTLSRequiresSecureCookieWithInternalLoopbackHost(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/auth/session", nil)
	if browserCookieSecure(r) {
		t.Fatal("plain loopback development unexpectedly requires Secure")
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	if !browserCookieSecure(r) {
		t.Fatal("HTTPS proxy to loopback backend did not require Secure")
	}
	r.Header.Del("X-Forwarded-Proto")
	r.Header.Set("Origin", "https://console.example")
	if !browserCookieSecure(r) {
		t.Fatal("HTTPS browser origin did not require Secure")
	}
}

func TestBrowserLoginIssuesServerCookieWithoutTokenBody(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		url    string
		origin string
		secure bool
	}{
		{name: "localhost HTTP", url: "http://localhost:8787/api/auth/login", origin: "http://localhost:8787"},
		{name: "public HTTPS", url: "https://console.example/api/auth/login", origin: "https://console.example", secure: true},
		{name: "public proxy HTTPS", url: "http://console.example/api/auth/login", origin: "http://console.example", secure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSessions()
			store.users["artex"].PasswordHash = string(hash)
			s := &Server{sessions: store, jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now)}
			r := httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-ARTEX-Browser-Session", "1")
			w := httptest.NewRecorder()
			s.login(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
			}
			var body map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if _, exposed := body["token"]; exposed {
				t.Fatal("browser login exposed the JWT in the response body")
			}
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != browserSessionCookie {
				t.Fatalf("cookies=%v, want one %s", cookies, browserSessionCookie)
			}
			c := cookies[0]
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Secure != tc.secure || c.MaxAge != int(jwtTTL/time.Second) || !s.sessionOK(c.Value) {
				t.Fatalf("cookie flags or session invalid: HttpOnly=%v SameSite=%v Secure=%v MaxAge=%d", c.HttpOnly, c.SameSite, c.Secure, c.MaxAge)
			}
		})
	}

	// Existing API clients keep their bearer response and receive no browser cookie.
	store := newMemSessions()
	store.users["artex"].PasswordHash = string(hash)
	s := &Server{sessions: store, jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now)}
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	w := httptest.NewRecorder()
	s.login(w, r)
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || !s.sessionOK(body.Token) || len(w.Result().Cookies()) != 0 {
		t.Fatalf("API login status=%d token-valid=%v cookies=%v err=%v", w.Code, s.sessionOK(body.Token), w.Result().Cookies(), err)
	}
}

func TestBrowserSessionUpgradeLogoutAndLocalStreamCORS(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: &sessionRevocationsStub{tokens: make(map[string]bool)}}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	check := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/auth/session", nil)
	check.AddCookie(&http.Cookie{Name: legacyBrowserCookie, Value: token})
	w := httptest.NewRecorder()
	s.authSession(w, check)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"authenticated":true`) {
		t.Fatalf("session status=%d body=%s", w.Code, w.Body.String())
	}
	if cookies := w.Result().Cookies(); len(cookies) != 2 || cookies[0].Name != browserSessionCookie || !cookies[0].HttpOnly || !s.sessionOK(cookies[0].Value) || cookies[1].Name != legacyBrowserCookie || cookies[1].MaxAge != -1 || s.sessionOK(token) {
		t.Fatalf("legacy cookie was not upgraded: %v", cookies)
	}
	legacyBearer, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	migrate := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/migrate", nil)
	migrate.Header.Set("Authorization", "Bearer "+legacyBearer)
	migrate.Header.Set("X-ARTEX-Browser-Session", "1")
	migrate.Header.Set("Origin", "http://localhost:8787")
	w = httptest.NewRecorder()
	s.authMigrate(w, migrate)
	cookies := w.Result().Cookies()
	if w.Code != 200 || len(cookies) != 1 || cookies[0].Name != browserSessionCookie || !cookies[0].HttpOnly || strings.Contains(w.Body.String(), legacyBearer) {
		t.Fatalf("migration status=%d cookies=%v body=%s", w.Code, cookies, w.Body.String())
	}
	migratedToken := cookies[0].Value
	if migratedToken == legacyBearer || s.sessionOK(legacyBearer) || !s.sessionOK(migratedToken) {
		t.Fatal("migration reused the legacy bearer or failed to revoke it")
	}
	oldClaims, oldValid := parseSessionClaims(legacyBearer, s.jwtKey)
	newClaims, newValid := parseSessionClaims(migratedToken, s.jwtKey)
	if !oldValid || !newValid || *newClaims.Pwd != *oldClaims.Pwd {
		t.Fatal("migration changed the authenticated password version")
	}
	w = httptest.NewRecorder()
	s.authMigrate(w, migrate)
	if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatalf("revoked legacy bearer was accepted again: status=%d cookies=%v", w.Code, w.Result().Cookies())
	}
	migrate.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	s.authMigrate(w, migrate)
	if w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("foreign migration status=%d cookies=%v", w.Code, w.Result().Cookies())
	}
	foreign := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/logout", nil)
	foreign.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: migratedToken})
	foreign.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	s.authLogout(w, foreign)
	if w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("foreign logout status=%d cookies=%v", w.Code, w.Result().Cookies())
	}
	logout := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/logout", nil)
	logout.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: migratedToken})
	logout.Header.Set("Origin", "http://localhost:8787")
	w = httptest.NewRecorder()
	s.authLogout(w, logout)
	if cookies := w.Result().Cookies(); w.Code != 200 || len(cookies) != 1 || cookies[0].MaxAge != -1 || !cookies[0].HttpOnly {
		t.Fatalf("logout status=%d cookies=%v", w.Code, cookies)
	}
	if s.sessionOK(migratedToken) {
		t.Fatal("logout left the same token valid as a copied bearer")
	}

	t.Setenv("ARTEX_BROWSER_DEV_ORIGIN", "http://localhost:5173")
	devMutation := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/logout", nil)
	devMutation.Header.Set("Origin", "http://localhost:5173")
	if !sameOrigin(devMutation) {
		t.Fatal("configured local console origin rejected for a backend mutation")
	}
	devMutation.Header.Set("Origin", "http://localhost:5174")
	if sameOrigin(devMutation) {
		t.Fatal("unconfigured local origin accepted for a backend mutation")
	}
	devMutation.Host = "console.example"
	devMutation.Header.Set("Origin", "http://localhost:5173")
	if sameOrigin(devMutation) {
		t.Fatal("local development origin accepted for a public backend")
	}
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		name, host, origin, wantOrigin, wantCredentials string
	}{
		{"dev stream", "localhost:8787", "http://localhost:5173", "http://localhost:5173", "true"},
		{"other local origin", "localhost:8787", "http://localhost:5174", "", ""},
		{"public backend", "console.example", "http://localhost:5173", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/api/logs/stream", nil)
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != tc.wantOrigin || w.Header().Get("Access-Control-Allow-Credentials") != tc.wantCredentials {
				t.Fatalf("CORS status=%d origin=%q credentials=%q", w.Code, w.Header().Get("Access-Control-Allow-Origin"), w.Header().Get("Access-Control-Allow-Credentials"))
			}
		})
	}
}

func TestBrowserMigrationRequiresDurableRevocationBeforeCookie(t *testing.T) {
	store := &sessionRevocationsStub{tokens: make(map[string]bool), revokeErr: errors.New("database unavailable")}
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: store}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/migrate", nil)
	request.Header.Set("Authorization", "Bearer "+legacy)
	request.Header.Set("X-ARTEX-Browser-Session", "1")
	request.Header.Set("Origin", "http://localhost:8787")
	w := httptest.NewRecorder()
	s.authMigrate(w, request)
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || !s.sessionOK(legacy) {
		t.Fatalf("failed revocation issued a cookie or invalidated the old session: status=%d", w.Code)
	}
	store.revokeErr = nil
	w = httptest.NewRecorder()
	s.authMigrate(w, request)
	if cookies := w.Result().Cookies(); w.Code != http.StatusOK || len(cookies) != 1 || cookies[0].Value == legacy || !s.sessionOK(cookies[0].Value) || s.sessionOK(legacy) {
		t.Fatalf("retry did not rotate the legacy session: status=%d cookies=%v", w.Code, cookies)
	}
}

func TestLegacyBrowserCookieRequiresDurableRevocation(t *testing.T) {
	store := &sessionRevocationsStub{tokens: make(map[string]bool), revokeErr: errors.New("database unavailable")}
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: store}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/auth/session", nil)
	r.AddCookie(&http.Cookie{Name: legacyBrowserCookie, Value: legacy})
	if extractToken(r) != "" || cookieAuthenticated(r) {
		t.Fatal("script-written legacy cookie still authorizes API requests")
	}
	w := httptest.NewRecorder()
	s.authSession(w, r)
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || !s.sessionOK(legacy) {
		t.Fatalf("failed revocation issued a session: status=%d cookies=%v", w.Code, w.Result().Cookies())
	}
	store.revokeErr = nil
	w = httptest.NewRecorder()
	s.authSession(w, r)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || len(cookies) != 2 || cookies[0].Name != browserSessionCookie || !cookies[0].HttpOnly || cookies[0].Value == legacy || !s.sessionOK(cookies[0].Value) || cookies[1].Name != legacyBrowserCookie || cookies[1].MaxAge != -1 || s.sessionOK(legacy) {
		t.Fatalf("legacy cookie was not retired: status=%d cookies=%v", w.Code, cookies)
	}
}

func TestBrowserSessionRetiresSeparateLegacyCookie(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: &sessionRevocationsStub{tokens: make(map[string]bool)}}
	current, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/auth/session", nil)
	r.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: current})
	r.AddCookie(&http.Cookie{Name: legacyBrowserCookie, Value: legacy})
	w := httptest.NewRecorder()
	s.authSession(w, r)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"authenticated":true`) || len(cookies) != 1 || cookies[0].Name != legacyBrowserCookie || cookies[0].MaxAge != -1 || !s.sessionOK(current) || s.sessionOK(legacy) {
		t.Fatalf("separate legacy cookie was not retired: status=%d cookies=%v", w.Code, cookies)
	}
}

func TestBrowserLogoutRevokesBothCookieTokens(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: &sessionRevocationsStub{tokens: make(map[string]bool)}}
	current, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/auth/logout", nil)
	r.Header.Set("Origin", "http://localhost:8787")
	r.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: current})
	r.AddCookie(&http.Cookie{Name: legacyBrowserCookie, Value: legacy})
	w := httptest.NewRecorder()
	s.authLogout(w, r)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || len(cookies) != 2 || cookies[0].Name != browserSessionCookie || cookies[0].MaxAge != -1 || cookies[1].Name != legacyBrowserCookie || cookies[1].MaxAge != -1 || s.sessionOK(current) || s.sessionOK(legacy) {
		t.Fatalf("logout did not retire both tokens: status=%d cookies=%v", w.Code, cookies)
	}
}
