package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTheDNSRouteIsSetOnlyWhileTheEdgeShakesHands(t *testing.T) {
	var (
		did  []string
		log  bytes.Buffer
		now  = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
		last time.Time
		fail error
	)
	d := &dnsRoute{
		handshake: func() (time.Time, error) { return last, fail },
		set:       func() { did = append(did, "set") },
		clear:     func() { did = append(did, "clear") },
		now:       func() time.Time { return now },
		log:       &log,
	}
	expect := func(when string, want ...string) {
		t.Helper()
		d.check()
		if !slices.Equal(did, want) {
			t.Fatalf("%s: did %v, want %v", when, did, want)
		}
	}
	expect("a revoked peer that never shook hands")
	last = now
	expect("the first handshake", "set")
	now = now.Add(handshakeStale - time.Second)
	expect("an idle but live tunnel", "set")
	fail, now = errors.New("unreadable"), now.Add(time.Hour)
	expect("an unreadable handshake", "set")
	fail = nil
	expect("the edge gone", "set", "clear")
	expect("still gone", "set", "clear")
	if !strings.Contains(log.String(), "no handshake with the edge since 2026-12-22T12:00:00Z") {
		t.Errorf("the log says %q", log.String())
	}
	last = now
	expect("back", "set", "clear", "set")
}
