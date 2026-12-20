package system

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
)

type stubTokens struct {
	tok string
	err error
}

func (s stubTokens) Token(context.Context) (string, error) { return s.tok, s.err }

func TestTargetNameSuccessAndValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/system/api/targets/t-1/registration-check" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			t.Fatalf("unexpected auth header: %q", r.Header.Get("Authorization"))
		}
		var q registrationQuestion
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if q.Subject != "sub-1" {
			t.Fatalf("unexpected subject: %q", q.Subject)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(registrationAnswer{TargetID: "t-1", TargetName: "workstation"})
	}))
	defer srv.Close()

	c := New(srv.URL+"/", stubTokens{tok: "tok-1"}, nil)
	name, err := c.TargetName(context.Background(), "t-1", "sub-1")
	if err != nil {
		t.Fatalf("TargetName: %v", err)
	}
	if name != "workstation" {
		t.Fatalf("expected workstation, got %q", name)
	}
}

func TestTargetNameErrorPaths(t *testing.T) {
	ctx := context.Background()

	// Blank subject -> 403.
	c := New("http://unused", nil, nil)
	_, err := c.TargetName(ctx, "t-1", "   ")
	if de, ok := domain.AsError(err); !ok || de.Kind != domain.KindForbidden {
		t.Fatalf("expected 403 for blank subject, got %v", err)
	}

	// Token source error -> 503.
	c = New("http://unused", stubTokens{err: errors.New("no token")}, nil)
	_, err = c.TargetName(ctx, "t-1", "sub-1")
	if de, ok := domain.AsError(err); !ok || de.Kind != domain.KindUnavailable {
		t.Fatalf("expected 503 on token failure, got %v", err)
	}

	// Bad URL syntax -> error.
	c = &Client{BaseURL: "http://[::1"}
	if _, err := c.TargetName(ctx, "t-1", "sub-1"); err == nil {
		t.Fatalf("expected error on bad URL")
	}

	// Transport error -> 503 (also exercises nil HTTP client fallback).
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closed.Close()
	c = &Client{BaseURL: closed.URL}
	_, err = c.TargetName(ctx, "t-1", "sub-1")
	if de, ok := domain.AsError(err); !ok || de.Kind != domain.KindUnavailable {
		t.Fatalf("expected 503 on transport error, got %v", err)
	}

	// Non-2xx -> 403.
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer refuse.Close()
	c = New(refuse.URL, nil, nil)
	_, err = c.TargetName(ctx, "t-1", "sub-1")
	if de, ok := domain.AsError(err); !ok || de.Kind != domain.KindForbidden {
		t.Fatalf("expected 403 on non-2xx, got %v", err)
	}

	// Unreadable JSON -> 403.
	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{`))
	}))
	defer badJSON.Close()
	c = New(badJSON.URL, nil, nil)
	_, err = c.TargetName(ctx, "t-1", "sub-1")
	if de, ok := domain.AsError(err); !ok || de.Kind != domain.KindForbidden {
		t.Fatalf("expected 403 on bad JSON, got %v", err)
	}

	// Mismatched targetId -> 403.
	mismatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(registrationAnswer{TargetID: "t-other", TargetName: "other"})
	}))
	defer mismatch.Close()
	c = New(mismatch.URL, nil, nil)
	_, err = c.TargetName(ctx, "t-1", "sub-1")
	if de, ok := domain.AsError(err); !ok || de.Kind != domain.KindForbidden {
		t.Fatalf("expected 403 on mismatched targetId, got %v", err)
	}
}
