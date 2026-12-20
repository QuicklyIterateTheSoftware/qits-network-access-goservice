package domain

import (
	"context"
	"sync"
	"time"
)

// PeerChanges wakes waiting peer long-polls (GET /private-edges/{application}/peers)
// whenever this process commits a change to the ACTIVE peer set.
type PeerChanges struct {
	mu    sync.Mutex
	count uint64
	ch    chan struct{}
}

// NewPeerChanges returns a PeerChanges hub ready for use.
func NewPeerChanges() *PeerChanges {
	return &PeerChanges{ch: make(chan struct{})}
}

// Count returns the current monotonic change counter.
func (c *PeerChanges) Count() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

// Signal increments the counter and wakes all waiting pollers.
func (c *PeerChanges) Signal() {
	c.mu.Lock()
	c.count++
	if c.ch != nil {
		close(c.ch)
	}
	c.ch = make(chan struct{})
	c.mu.Unlock()
}

// Await blocks until the counter moves past seen, timeout elapses, or ctx is cancelled.
func (c *PeerChanges) Await(ctx context.Context, seen uint64, timeout time.Duration) error {
	if timeout <= 0 {
		return nil
	}
	c.mu.Lock()
	if c.count != seen {
		c.mu.Unlock()
		return nil
	}
	if c.ch == nil {
		c.ch = make(chan struct{})
	}
	ch := c.ch
	c.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
