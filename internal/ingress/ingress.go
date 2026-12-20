// Package ingress puts the platform edge's credential gate and CORS in front of
// the service when callers reach it directly over TLS (qits-3260).
package ingress

import (
	"net/http"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/cors"
)

// HealthPaths are the deployer's probes under /network-access/q, admitted without
// a credential on an exact match.
var HealthPaths = []string{
	"/network-access/q/health",
	"/network-access/q/health/live",
	"/network-access/q/health/ready",
	"/network-access/q/health/started",
}

// Options say what to put in front of the handler.
type Options struct {
	Gate   *auth.Normalizer
	CORS   bool
	Domain string
}

// Wrap puts CORS (preflight before gate) and the credential gate in front of h.
func Wrap(h http.Handler, o Options) http.Handler {
	out := h
	if o.Gate != nil {
		o.Gate.HealthPaths = append([]string{}, HealthPaths...)
		out = o.Gate.Middleware(h)
	}
	if o.CORS {
		out = cors.Middleware(o.Domain)(out)
	}
	return out
}
