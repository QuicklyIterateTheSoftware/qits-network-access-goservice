package idp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type stubTokens struct {
	tok string
	err error
}

func (s stubTokens) Token(context.Context) (string, error) { return s.tok, s.err }

const (
	aliceID = "11111111-1111-1111-1111-111111111111"
	bobID   = "22222222-2222-2222-2222-222222222222"
	ghostID = "33333333-3333-3333-3333-333333333333"
)

func TestUserNamesNonUUIDAndBlank(t *testing.T) {
	u := NewUserNames("http://unused", stubTokens{tok: "t"}, nil)
	if got := u.Of("   "); got != nil {
		t.Fatalf("expected nil for blank, got %q", *got)
	}
	if got := u.Of("dev-qits-gateway"); got == nil || *got != "dev-qits-gateway" {
		t.Fatalf("expected non-UUID returned as-is, got %v", got)
	}
	if got := u.Of("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"); got == nil || *got != "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz" {
		t.Fatalf("expected invalid 36-char string returned as-is, got %v", got)
	}
}

func TestUserNamesCachesAndRefreshesAfterTTL(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/idp/api/user-subjects" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Errorf("missing bearer header: %q", r.Header.Get("Authorization"))
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`[{"subject":"` + aliceID + `","username":"alice"},{"subject":"","username":"skip"}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"subject":"` + aliceID + `","username":"alice-2"},{"subject":"` + bobID + `","username":"bob"}]`))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	u := NewUserNames(srv.URL+"/", stubTokens{tok: "secret"}, nil)
	u.Now = func() time.Time { return now }

	if got := u.Of(aliceID); got == nil || *got != "alice" {
		t.Fatalf("expected alice, got %v", got)
	}
	// Cached hit should not re-fetch.
	if got := u.Of(aliceID); got == nil || *got != "alice" {
		t.Fatalf("expected cached alice, got %v", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 fetch, got %d", calls.Load())
	}

	// Unknown subject within retryAfter backoff does not hammer IDP.
	if got := u.Of(bobID); got != nil {
		t.Fatalf("expected nil for bob within backoff, got %q", *got)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected backoff to suppress fetch, got %d", calls.Load())
	}

	// After retryAfter, missing subject triggers refresh.
	now = now.Add(retryAfter + time.Second)
	if got := u.Of(bobID); got == nil || *got != "bob" {
		t.Fatalf("expected bob after backoff, got %v", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 fetches, got %d", calls.Load())
	}

	// After freshTTL, known subject refreshes too.
	now = now.Add(freshTTL + time.Second)
	if got := u.Of(aliceID); got == nil || *got != "alice-2" {
		t.Fatalf("expected refreshed alice-2, got %v", got)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 fetches, got %d", calls.Load())
	}
}

func TestUserNamesErrorPaths(t *testing.T) {
	// Missing tokens / BaseURL.
	u := &UserNames{}
	if got := u.Of(ghostID); got != nil {
		t.Fatalf("expected nil with empty config, got %v", got)
	}

	// Token error.
	u = &UserNames{BaseURL: "http://127.0.0.1:1", Tokens: stubTokens{err: errors.New("boom")}}
	if got := u.Of(ghostID); got != nil {
		t.Fatalf("expected nil on token error, got %v", got)
	}

	// Bad URL syntax.
	u = &UserNames{BaseURL: "http://[::1", Tokens: stubTokens{tok: "t"}}
	if got := u.Of(ghostID); got != nil {
		t.Fatalf("expected nil on bad URL, got %v", got)
	}

	// Non-2xx status.
	statusSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer statusSrv.Close()
	u = &UserNames{BaseURL: statusSrv.URL, Tokens: stubTokens{tok: "t"}}
	if got := u.Of(ghostID); got != nil {
		t.Fatalf("expected nil on 500, got %v", got)
	}

	// Malformed JSON.
	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer badJSON.Close()
	u = &UserNames{BaseURL: badJSON.URL, Tokens: stubTokens{tok: "t"}}
	if got := u.Of(ghostID); got != nil {
		t.Fatalf("expected nil on malformed JSON, got %v", got)
	}

	// Transport error (closed server).
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closed.Close()
	u = &UserNames{BaseURL: closed.URL, Tokens: stubTokens{tok: "t"}}
	if got := u.Of(ghostID); got != nil {
		t.Fatalf("expected nil on connection refused, got %v", got)
	}
}
