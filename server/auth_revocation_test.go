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

// bearerSessionRevocationsStub stands in for the revocation store (the database in
// production). A token is revoked by its digest, not by its value.
type bearerSessionRevocationsStub struct {
	tokens map[string]bool
	err    error
}

func (s *bearerSessionRevocationsStub) IsSessionRevoked(token string) (bool, error) {
	return s.tokens[token], s.err
}

func (s *bearerSessionRevocationsStub) RevokeSession(token string, _ time.Time) error {
	s.tokens[token] = true
	return nil
}

// A revocation store that cannot answer must not be read as "not revoked": the
// session is refused, and so is a session without a store when one is required.
func TestBearerSessionRevocationReadFailureFailsClosed(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: &bearerSessionRevocationsStub{err: errors.New("database unavailable")}}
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

// Two sessions issued in the same second must not share a token: the random
// identifier gives every session its own name in the revocation ledger.
func TestBearerSessionsHaveDistinctIdentifiers(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	key := s.jwtKey
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	first, err := s.issueSession(req, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.issueSession(req, 0)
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

// The session is a bearer token: the login response carries it and no cookie
// is set, so the browser never holds a session credential the page can read.
func TestLoginReturnsBearerTokenWithoutSessionCookie(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	getSnapshot := func(string, string) (string, bool, int64, error) { return string(hash), true, 0, nil }
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now)}
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	w := httptest.NewRecorder()
	s.login(w, r, getSnapshot)
	if w.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Token == "" || !s.sessionOK(body.Token) {
		t.Fatalf("login returned no usable token: %q", body.Token)
	}
	if cookies := w.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("login set a session cookie: %v", cookies)
	}
}

// Logout revokes the bearer token before the client drops its copy, so a token
// that was copied stops working at once.
func TestLogoutRevokesTheBearerToken(t *testing.T) {
	s := &Server{sessions: newMemSessions(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), revocations: &bearerSessionRevocationsStub{tokens: make(map[string]bool)}}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if !s.sessionOK(token) {
		t.Fatal("a fresh session was refused")
	}
	anon := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	w := httptest.NewRecorder()
	s.authLogout(w, anon)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("logout without a token: status=%d, want 401", w.Code)
	}
	if !s.sessionOK(token) {
		t.Fatal("a refused logout revoked the session")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w = httptest.NewRecorder()
	s.authLogout(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", w.Code, w.Body.String())
	}
	if s.sessionOK(token) {
		t.Fatal("logout left the same token valid as a copied bearer")
	}
}
