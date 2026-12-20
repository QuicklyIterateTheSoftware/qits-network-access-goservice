// Package system verifies a node's registration token against qits-system.
package system

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
)

const errRefused = "this registration token is not for this target"

// TokenSource returns this service's bearer token for outbound calls.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// Client asks qits-system whether a registration token belongs to a target.
type Client struct {
	BaseURL string
	Tokens  TokenSource
	HTTP    *http.Client
	Log     *slog.Logger
}

// New returns a Client targeting baseURL with sensible timeouts.
func New(baseURL string, tokens TokenSource, log *slog.Logger) *Client {
	c := httpx.NewClient(nil)
	c.Timeout = 10 * time.Second
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Tokens:  tokens,
		HTTP:    c,
		Log:     log,
	}
}

type registrationQuestion struct {
	Subject string `json:"subject"`
}

type registrationAnswer struct {
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
}

// TargetName verifies subject as targetID's registration token at qits-system
// and returns qits-system's targetName (or a domain 403/503).
func (c *Client) TargetName(ctx context.Context, targetID, subject string) (string, error) {
	if strings.TrimSpace(subject) == "" {
		return "", domain.Forbidden(errRefused)
	}
	var bearer string
	if c.Tokens != nil {
		tok, err := c.Tokens.Token(ctx)
		if err != nil {
			c.log().Warn("no qits bearer to ask qits-system with", "error", err)
			return "", domain.Unavailable("qits-system cannot be asked; retry the join")
		}
		bearer = tok
	}

	body, err := json.Marshal(registrationQuestion{Subject: subject})
	if err != nil {
		return "", err
	}
	endpoint := c.BaseURL + "/system/api/targets/" + url.PathEscape(targetID) + "/registration-check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = httpx.NewClient(nil)
		httpClient.Timeout = 10 * time.Second
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		c.log().Warn("qits-system could not be asked about target registration", "targetId", targetID, "error", err)
		return "", domain.Unavailable("qits-system cannot be reached; retry the join")
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.log().Info("qits-system refused target registration", "subject", subject, "targetId", targetID, "status", resp.StatusCode)
		return "", domain.Forbidden(errRefused)
	}
	var ans registrationAnswer
	if err := json.NewDecoder(resp.Body).Decode(&ans); err != nil {
		c.log().Warn("qits-system returned unreadable registration answer", "targetId", targetID, "error", err)
		return "", domain.Forbidden(errRefused)
	}
	if ans.TargetID != targetID {
		c.log().Warn("qits-system answered registration check for wrong target",
			"expected", targetID, "got", ans.TargetID)
		return "", domain.Forbidden(errRefused)
	}
	return ans.TargetName, nil
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// Checker is implemented by Client and test doubles.
type Checker interface {
	TargetName(ctx context.Context, targetID, subject string) (string, error)
}

var _ Checker = (*Client)(nil)
var _ = fmt.Sprint
