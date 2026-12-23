package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (errReader) Close() error             { return nil }

func TestAuthAndHelpersEdgeCases(t *testing.T) {
	if hasAnyRole(nil, readRoles) {
		t.Fatal("nil claims should not match roles")
	}
	if subjectOf(nil) != "" {
		t.Fatal("nil claims subject should be empty")
	}
	if isOwnServiceClient(nil, "dev", "app") {
		t.Fatal("nil claims should not be own service client")
	}
	if isOwnServiceClient(&auth.Claims{Subject: "dev-app", Act: json.RawMessage(`{"sub":"x"}`)}, "dev", "app") {
		t.Fatal("act claim should be refused")
	}
	if isOwnServiceClient(&auth.Claims{Subject: "wrong"}, "dev", "app") {
		t.Fatal("wrong subject should be refused")
	}
	if isRunnerOf(nil, "t1") {
		t.Fatal("nil claims should not be runner")
	}

	// jwtStringClaim edge cases
	if got := jwtStringClaim("no-dots", "k"); got != "" {
		t.Fatalf("expected empty for no dots, got %q", got)
	}
	if got := jwtStringClaim("a.!!!.c", "k"); got != "" {
		t.Fatalf("expected empty for bad b64, got %q", got)
	}
	badJSON := base64.RawURLEncoding.EncodeToString([]byte(`{not-json`))
	if got := jwtStringClaim("a."+badJSON+".c", "k"); got != "" {
		t.Fatalf("expected empty for bad json, got %q", got)
	}
	numVal := base64.RawURLEncoding.EncodeToString([]byte(`{"k":123}`))
	if got := jwtStringClaim("a."+numVal+".c", "k"); got != "" {
		t.Fatalf("expected empty for non-string claim, got %q", got)
	}
	okVal := base64.RawURLEncoding.EncodeToString([]byte(`{"k":"ok"}`))
	if got := jwtStringClaim("a."+okVal+".c", "k"); got != "ok" {
		t.Fatalf("expected ok, got %q", got)
	}

	// ifNoneMatchMatches variants
	if ifNoneMatchMatches("", "abc") {
		t.Fatal("empty header should not match")
	}
	if !ifNoneMatchMatches(`"other", W/"abc"`, "abc") {
		t.Fatal("weak tag in list should match")
	}
	if ifNoneMatchMatches(`"other"`, "abc") {
		t.Fatal("non-matching tag should not match")
	}

	// decodeRequiredJSON nil body and read error
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Body = nil
	var dst map[string]any
	if decodeRequiredJSON(rec, req, &dst, "need body") || rec.Code != http.StatusBadRequest {
		t.Fatalf("nil body: code=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/", errReader{})
	if decodeRequiredJSON(rec, req, &dst, "need body") || rec.Code != http.StatusBadRequest {
		t.Fatalf("err body: code=%d", rec.Code)
	}

	// writeError for every domain.ErrorKind + generic 500
	s := New(Options{})
	for _, tc := range []struct {
		err  error
		want int
	}{
		{domain.BadRequest("b"), http.StatusBadRequest},
		{domain.Forbidden("f"), http.StatusForbidden},
		{domain.NotFound("n"), http.StatusNotFound},
		{domain.Conflict("c").WithCode(domain.CodeTaken), http.StatusConflict},
		{domain.Unavailable("u"), http.StatusServiceUnavailable},
		{&domain.Error{Kind: 99, Message: "weird"}, http.StatusInternalServerError},
		{errors.New("db down"), http.StatusInternalServerError},
	} {
		w := httptest.NewRecorder()
		s.writeError(w, httptest.NewRequest(http.MethodGet, "/", nil), tc.err)
		if w.Code != tc.want {
			t.Fatalf("writeError(%v) = %d, want %d", tc.err, w.Code, tc.want)
		}
	}

	// ParseWait overflow
	if _, err := ParseWait("9999999999999999999999999999999s"); err == nil {
		t.Fatal("expected overflow error from ParseWait")
	}
}
