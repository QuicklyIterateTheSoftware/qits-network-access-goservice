package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"qits.wohlben.eu/qits-integrations-golib/auth"
)

const (
	RoleAdmin                    = "qits:admin"
	RoleAdminAgent               = "qits:admin-agent"
	RoleDeskAdmin                = "qits:desk-admin"
	RoleDesk                     = "qits:desk"
	RoleAgent                    = "qits:agent"
	RoleSystem                   = "qits:system"
	RoleTargetRunnerRegistration = "qits:target-runner-registration"
	RoleTargetRunner             = "qits:target-runner"

	runnerContextKind = "target-runner"
)

var (
	readRoles = []string{
		RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleDesk, RoleAgent, RoleSystem,
	}
	writeRoles = []string{
		RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleDesk, RoleSystem,
	}
	nodeJoinRoles = []string{
		RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleDesk, RoleSystem, RoleTargetRunnerRegistration,
	}
	nodeReadOrRunnerRoles = []string{
		RoleAdmin, RoleAdminAgent, RoleDeskAdmin, RoleDesk, RoleAgent, RoleSystem,
		RoleTargetRunnerRegistration, RoleTargetRunner,
	}
	deleteEdgeRoles = []string{RoleAdmin, RoleSystem}
	systemOnlyRoles = []string{RoleSystem}
)

func hasAnyRole(c *auth.Claims, roles []string) bool {
	if c == nil {
		return false
	}
	for _, role := range roles {
		if c.HasRole(role) {
			return true
		}
	}
	return false
}

// isOwnServiceClient reports whether claims represent application's own service
// client in environment: sub == "<environment>-<application>", groups carry
// "qits:system" and "clients/<sub>", and no RFC 8693 "act" claim is present.
func isOwnServiceClient(c *auth.Claims, environment, application string) bool {
	if c == nil || application == "" || environment == "" {
		return false
	}
	if len(c.Act) != 0 {
		return false
	}
	expectedSub := environment + "-" + application
	if c.Subject != expectedSub {
		return false
	}
	return c.HasRole(RoleSystem) && c.HasRole("clients/"+expectedSub)
}

// isRunnerOf reports whether claims represent targetID's own target-runner client:
// role qits:target-runner, no "act" claim, context_kind == "target-runner",
// and context_id == targetID (read from the validated raw JWT payload).
func isRunnerOf(c *auth.Claims, targetID string) bool {
	if c == nil || !c.HasRole(RoleTargetRunner) || len(c.Act) != 0 {
		return false
	}
	if c.ContextKind != runnerContextKind {
		return false
	}
	return jwtStringClaim(c.Raw, "context_id") == targetID
}

// jwtStringClaim extracts a top-level string claim from an already-validated JWT.
func jwtStringClaim(raw, key string) string {
	parts := strings.Split(raw, ".")
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return ""
	}
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
