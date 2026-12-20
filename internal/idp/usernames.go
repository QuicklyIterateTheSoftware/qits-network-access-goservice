// Package idp resolves user subjects to usernames for PeerRegistered's ownerName twin (qits-2958).
package idp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

const (
	freshTTL   = 10 * time.Minute
	retryAfter = 30 * time.Second
)

// TokenSource returns this service's bearer token for outbound calls.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

type subjectView struct {
	Subject  string `json:"subject"`
	Username string `json:"username"`
}

// UserNames caches qits-idp's GET /idp/api/user-subjects for 10 minutes with a 30s error backoff.
type UserNames struct {
	BaseURL string
	Tokens  TokenSource
	HTTP    *http.Client
	Log     *slog.Logger
	Now     func() time.Time

	mu      sync.Mutex
	names   map[string]string
	readAt  time.Time
	askedAt time.Time
}

// NewUserNames returns a UserNames resolver for baseURL.
func NewUserNames(baseURL string, tokens TokenSource, log *slog.Logger) *UserNames {
	c := httpx.NewClient(nil)
	c.Timeout = 5 * time.Second
	return &UserNames{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Tokens:  tokens,
		HTTP:    c,
		Log:     log,
	}
}

// Of resolves subject to a readable display name, or nil if unavailable.
func (u *UserNames) Of(subject string) *string {
	if strings.TrimSpace(subject) == "" {
		return nil
	}
	if !isUUID(subject) {
		s := subject
		return &s
	}

	u.mu.Lock()
	known, ok := u.names[subject]
	fresh := !u.readAt.IsZero() && u.now().Before(u.readAt.Add(freshTTL))
	u.mu.Unlock()

	if !ok || !fresh {
		u.refresh()
		u.mu.Lock()
		known, ok = u.names[subject]
		u.mu.Unlock()
	}
	if !ok {
		return nil
	}
	return &known
}

func (u *UserNames) refresh() {
	u.mu.Lock()
	now := u.now()
	if !u.askedAt.IsZero() && now.Before(u.askedAt.Add(retryAfter)) {
		u.mu.Unlock()
		return
	}
	u.askedAt = now
	u.mu.Unlock()

	if u.Tokens == nil || u.BaseURL == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bearer, err := u.Tokens.Token(ctx)
	if err != nil || strings.TrimSpace(bearer) == "" {
		u.log().Debug("no qits bearer; leaving people's names out of events", "error", err)
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.BaseURL+"/idp/api/user-subjects", nil)
	if err != nil {
		return
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)

	httpClient := u.HTTP
	if httpClient == nil {
		httpClient = httpx.NewClient(nil)
		httpClient.Timeout = 5 * time.Second
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		u.log().Warn("qits-idp user subjects could not be read; people's names omitted from events", "error", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		u.log().Warn("qits-idp user subjects refused; people's names omitted from events", "status", resp.StatusCode)
		return
	}
	var views []subjectView
	if err := json.NewDecoder(resp.Body).Decode(&views); err != nil {
		u.log().Warn("qits-idp user subjects unreadable", "error", err)
		return
	}
	next := make(map[string]string, len(views))
	for _, v := range views {
		if v.Subject != "" && v.Username != "" {
			next[v.Subject] = v.Username
		}
	}
	u.mu.Lock()
	u.names = next
	u.readAt = now
	u.mu.Unlock()
}

func (u *UserNames) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *UserNames) log() *slog.Logger {
	if u.Log != nil {
		return u.Log
	}
	return slog.Default()
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}
