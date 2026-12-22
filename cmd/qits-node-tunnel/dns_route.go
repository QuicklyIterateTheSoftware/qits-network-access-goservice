package main

import (
	"fmt"
	"io"
	"time"
)

// handshakeStale is how old the last handshake may be before the edge counts as gone. The keepalive
// (wgipc.Keepalive) makes a live tunnel shake hands about every 2 minutes, and WireGuard refuses a
// session after 3.
const handshakeStale = 4 * time.Minute

// dnsRoute sends the platform's zone to the edge's resolver only while the edge answers (qits-4390).
// An edge that revoked this node's peer, because its target was deleted, never shakes hands again;
// with the route still set, every name in the zone would time out on this host, the public ones that
// a new install line needs included. Without the route they resolve as on any other host. The route
// comes back with the next handshake.
type dnsRoute struct {
	handshake func() (time.Time, error)
	set       func()
	clear     func()
	now       func() time.Time
	log       io.Writer

	on bool
}

// check looks once. A handshake that cannot be read changes nothing.
func (d *dnsRoute) check() {
	last, err := d.handshake()
	if err != nil {
		return
	}
	live := !last.IsZero() && d.now().Sub(last) < handshakeStale
	switch {
	case live && !d.on:
		d.set()
	case !live && d.on:
		fmt.Fprintf(d.log, "%s: no handshake with the edge since %s; its DNS is not used until the next one\n",
			"qits0", last.UTC().Format(time.RFC3339))
		d.clear()
	default:
		return
	}
	d.on = live
}

// watch checks now and at every tick, until the returned stop, which waits for the last check.
func (d *dnsRoute) watch(every time.Duration) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			d.check()
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}
