package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-network-access-goservice/internal/client/tunnel"
)

// onboardingTokenEnv names the onboarding token the one-line install script passes. The script
// passes it only this way: argv is world-readable in /proc, so --token is for a person typing.
const onboardingTokenEnv = "QITS_ONBOARDING_TOKEN"

// onboardingKeyEnv names the download key the install script sets when the token carries none.
const onboardingKeyEnv = "QITS_ONBOARDING_KEY"

// keyHeader carries the download key on every request to the public host (qits-5197).
const keyHeader = "Qits-Key"

// tokenKey is the download key inside a new-shape token qits_onb_<k>_<key>~<secret> (<k> is one
// character); ok is false for an old-shape token.
func tokenKey(token string) (string, bool) {
	const lead = len("qits_onb_") + len("k_")
	if len(token) <= lead {
		return "", false
	}
	return downloadkey.FromToken(token, token[:lead])
}

type redeemRequest struct {
	Token     string `json:"token"`
	PublicKey string `json:"publicKey"`
	Name      string `json:"name"`
	key       string // the download key; a header, never in the body
}

// redeem buys a tunnel with an onboarding token (qits-onboarding's public POST <base>/redeem, no
// Authorization header) and then does what join does with the answer. The 201 also carries
// `kind` and `next`, which tunnel.Parse ignores.
func (j *joiner) redeem(args []string, env func(string) string) int {
	flags := flag.NewFlagSet("redeem", flag.ContinueOnError)
	flags.SetOutput(j.stderr)
	base := flags.String("url", "", "qits-onboarding's public base, e.g. https://public.qits.<domain>/onboarding")
	name := flags.String("name", "", "this node's name (default: the short host name)")
	flagToken := flags.String("token", "", "the onboarding token (default: "+onboardingTokenEnv+")")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() > 0 || *base == "" {
		fmt.Fprintln(j.stderr, "redeem needs --url")
		return exitUsage
	}
	endpoint, err := redeemURL(*base)
	if err != nil {
		fmt.Fprintln(j.stderr, err)
		return exitUsage
	}
	token := strings.TrimSpace(*flagToken)
	if token == "" {
		token = strings.TrimSpace(env(onboardingTokenEnv))
	}
	if token == "" {
		fmt.Fprintf(j.stderr, "redeem needs the onboarding token in %s (or --token)\n", onboardingTokenEnv)
		return exitUsage
	}
	if *name == "" {
		*name = j.shortHostname()
	}
	if code := j.preflight(); code != exitJoined {
		return code
	}
	public, code := j.nodeKey()
	if code != exitJoined {
		return code
	}
	key, ok := tokenKey(token)
	if !ok {
		// An old-shape token carries none; the install script may hand the key over on its own.
		if envKey := strings.TrimSpace(env(onboardingKeyEnv)); envKey != "" {
			if _, err := downloadkey.Parse(envKey); err != nil {
				fmt.Fprintf(j.stderr, "%s is not a download key\n", onboardingKeyEnv)
				return exitUsage
			}
			key = envKey
		}
	}
	answer, code := j.postRedeem(endpoint, redeemRequest{Token: token, PublicKey: public, Name: *name, key: key})
	if code != exitJoined {
		return code
	}
	if code := j.install(answer); code != exitJoined {
		return code
	}
	fmt.Fprintf(j.stdout, "joined the private network as %s (peer %s), via %s:%d\n",
		answer.TunnelIP, answer.PeerID, answer.Edge.PublicAddress, answer.Edge.ListenPort)
	return exitJoined
}

// redeemURL is <base>/redeem; the base must be an absolute http(s) URL.
func redeemURL(base string) (string, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("--url %q is not an http(s) URL", base)
	}
	return u.String() + "/redeem", nil
}

func (j *joiner) postRedeem(endpoint string, body redeemRequest) (tunnel.Tunnel, int) {
	payload, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		fmt.Fprintln(j.stderr, redact(err, body.Token))
		return tunnel.Tunnel{}, exitUsage
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if body.key != "" {
		req.Header.Set(keyHeader, body.key)
	}
	resp, err := j.client.Do(req)
	if err != nil {
		fmt.Fprintln(j.stderr, "qits-onboarding cannot be reached:", redact(err, body.Token))
		return tunnel.Tunnel{}, exitRefused
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		fmt.Fprintln(j.stderr, "read the redeem answer:", err)
		return tunnel.Tunnel{}, exitRefused
	}
	switch resp.StatusCode {
	case http.StatusCreated:
		answer, err := tunnel.Parse(data)
		if err != nil {
			fmt.Fprintln(j.stderr, err)
			return tunnel.Tunnel{}, exitFailed
		}
		return answer, exitJoined
	case http.StatusForbidden:
		fmt.Fprintln(j.stderr, "the onboarding token was refused (used, expired or revoked); paste a fresh line")
	case http.StatusConflict:
		fmt.Fprintf(j.stderr, "the name %q is taken; run the line again with --name <another name>\n", body.Name)
	case http.StatusServiceUnavailable:
		fmt.Fprintln(j.stderr, "qits-onboarding cannot enroll a node right now; try again later")
	default:
		message := strings.TrimSpace(string(data))
		var r struct {
			Error  string `json:"error"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(data, &r) == nil && r.Error != "" {
			message = strings.TrimSpace(r.Error + " " + r.Detail)
		}
		message = strings.ReplaceAll(message, body.Token, "<token>")
		fmt.Fprintf(j.stderr, "qits-onboarding refused the redeem: %d %s\n", resp.StatusCode, message)
	}
	return tunnel.Tunnel{}, exitRefused
}
