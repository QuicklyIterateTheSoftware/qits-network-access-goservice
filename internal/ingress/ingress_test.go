package ingress

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func TestWrapNoMiddlewareAndWithGateAndCORS(t *testing.T) {
	base := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// No gate, no CORS -> passes straight through.
	h := Wrap(base, Options{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/network-access/api/peers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// Gate + CORS: health paths admitted without credential, CORS preflight handled before gate.
	gate := &auth.Normalizer{Validator: &auth.Validator{IdpURL: "http://idp.example.test"}}
	wrapped := Wrap(base, Options{Gate: gate, CORS: true, Domain: "example.test"})
	if len(gate.HealthPaths) != len(HealthPaths) {
		t.Fatalf("expected %d health paths, got %d", len(HealthPaths), len(gate.HealthPaths))
	}

	healthRec := httptest.NewRecorder()
	wrapped.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/network-access/q/health/ready", nil))
	if healthRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for health path, got %d", healthRec.Code)
	}

	preflight := httptest.NewRequest(http.MethodOptions, "/network-access/api/peers", nil)
	preflight.Header.Set("Origin", "https://qits.example.test")
	preflight.Header.Set("Access-Control-Request-Method", http.MethodGet)
	preRec := httptest.NewRecorder()
	wrapped.ServeHTTP(preRec, preflight)
	if preRec.Code != http.StatusNoContent && preRec.Code != http.StatusOK {
		t.Fatalf("expected 204/200 for CORS preflight, got %d", preRec.Code)
	}
}
