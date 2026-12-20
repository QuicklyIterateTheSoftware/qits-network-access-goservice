// Package bus defines qits-network-access's durable eventstream listeners.
package bus

import (
	"context"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
)

const (
	TargetDeletedConsumerID = "network-access-target-deleted"
	UserDeletedConsumerID   = "network-access-user-deleted"

	EventTargetDeleted = "TargetDeleted"
	EventUserDeleted   = "UserDeleted"
)

type targetDeletedPayload struct {
	TargetID   string `json:"targetId"`
	TargetName string `json:"targetName"`
}

type userDeletedPayload struct {
	UserID   string `json:"userId"`
	Username string `json:"username"`
}

// Listeners returns the durable TargetDeleted and UserDeleted listeners for environment.
func Listeners(registry *domain.PeerRegistry, environment string, log *slog.Logger) []eventstream.Listener {
	if log == nil {
		log = slog.Default()
	}
	return []eventstream.Listener{
		{
			ConsumerID:      TargetDeletedConsumerID,
			Names:           []string{EventTargetDeleted},
			ReplayFromEpoch: true,
			Selects: func(f eventstream.Frame) bool {
				return ours(f, environment)
			},
			Handle: func(ctx context.Context, _ pgx.Tx, f eventstream.Frame) error {
				var p targetDeletedPayload
				if err := f.Decode(&p); err != nil {
					log.Warn("unreadable TargetDeleted payload; settled unhandled", "event", f.ID, "error", err)
					return nil
				}
				uid, err := parseUUID(p.TargetID)
				if err != nil {
					log.Warn("TargetDeleted names no valid targetId; settled unhandled", "event", f.ID)
					return nil
				}
				found, err := registry.NodeDeleted(ctx, uid, "qits-system")
				if err != nil {
					return err
				}
				if found {
					log.Info("node left tunnel on TargetDeleted", "targetId", uid, "targetName", p.TargetName, "event", f.ID)
				}
				return nil
			},
		},
		{
			ConsumerID:      UserDeletedConsumerID,
			Names:           []string{EventUserDeleted},
			ReplayFromEpoch: true,
			Selects: func(f eventstream.Frame) bool {
				return ours(f, environment)
			},
			Handle: func(ctx context.Context, _ pgx.Tx, f eventstream.Frame) error {
				var p userDeletedPayload
				if err := f.Decode(&p); err != nil {
					log.Warn("unreadable UserDeleted payload; settled unhandled", "event", f.ID, "error", err)
					return nil
				}
				uid, err := parseUUID(p.UserID)
				if err != nil {
					log.Warn("UserDeleted names no valid userId; settled unhandled", "event", f.ID)
					return nil
				}
				n, err := registry.RevokeDevicesOf(ctx, uid, "qits-idp")
				if err != nil {
					return err
				}
				if n > 0 {
					log.Info("revoked device peers of deleted user", "count", n, "userId", uid, "username", p.Username, "event", f.ID)
				}
				return nil
			},
		},
	}
}

func ours(f eventstream.Frame, environment string) bool {
	if f.Environment == "" {
		return true
	}
	return f.Environment == environment
}

func parseUUID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	u, err := uuid.Parse(s)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}
