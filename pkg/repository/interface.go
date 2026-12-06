package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/pkce"
)

var (
	ErrDeviceAuthorizationConflict = errors.New("device authorization already exists")
	ErrDeviceAuthorizationExpired  = errors.New("device authorization expired")
)

type Repository interface {
	fosite.Storage
	oauth2.CoreStorage
	oauth2.TokenRevocationStorage
	pkce.PKCERequestStorage
	DynamicClientStorage
	AuthorizeRequestStorage
	DeviceAuthorizationStorage
	Close() error
}

type DynamicClientStorage interface {
	RegisterClient(ctx context.Context, client fosite.Client) error
}

type AuthorizeRequestStorage interface {
	CreateAuthorizeRequest(ctx context.Context, request fosite.AuthorizeRequester) error
	GetAuthorizeRequest(ctx context.Context, requestID string) (fosite.AuthorizeRequester, error)
	DeleteAuthorizeRequest(ctx context.Context, requestID string) error
}

type DeviceAuthorizationStatus string

const (
	DeviceAuthorizationPending    DeviceAuthorizationStatus = "pending"
	DeviceAuthorizationAuthorized DeviceAuthorizationStatus = "authorized"
	DeviceAuthorizationDenied     DeviceAuthorizationStatus = "denied"
	DeviceAuthorizationConsumed   DeviceAuthorizationStatus = "consumed"
)

type DeviceAuthorization struct {
	CodeHash     string
	UserCode     string
	RequestID    string
	ClientID     string
	Scopes       []string
	Audience     []string
	Status       DeviceAuthorizationStatus
	SessionData  json.RawMessage
	CreatedAt    time.Time
	ExpiresAt    time.Time
	LastPolledAt time.Time
	PollInterval int64
}

type DeviceAuthorizationStorage interface {
	CreateDeviceAuthorization(ctx context.Context, authorization *DeviceAuthorization) error
	GetDeviceAuthorizationByCode(ctx context.Context, codeHash string) (*DeviceAuthorization, error)
	GetDeviceAuthorizationByUserCode(ctx context.Context, userCode string) (*DeviceAuthorization, error)
	AuthorizeDeviceAuthorization(ctx context.Context, userCode string, sessionData json.RawMessage) error
	DenyDeviceAuthorization(ctx context.Context, userCode string) error
	PollDeviceAuthorization(ctx context.Context, codeHash string, now time.Time) (*DeviceAuthorization, bool, error)
	CompleteDeviceAuthorization(ctx context.Context, codeHash string, now time.Time, accessSignature, refreshSignature string, requester fosite.Requester) error
}

func restoreSession(req *fosite.Request, sessionData json.RawMessage, sess fosite.Session) error {
	if len(sessionData) > 0 && sess != nil {
		if err := json.Unmarshal(sessionData, sess); err != nil {
			return fmt.Errorf("failed to unmarshal session data: %w", err)
		}
		req.SetSession(sess)
	}
	return nil
}

// isRotatedBeyondGracePeriod reports whether a rotated refresh token entry may
// no longer be presented. Rotated entries are kept for RefreshTokenGracePeriod
// so that clients can safely retry a refresh request, e.g. after a network
// failure. Beyond that window, presenting the rotated token is treated as
// reuse: fosite turns the ErrInactiveToken error into grant-wide revocation
// (RFC 6819, section 5.2.2.3).
func isRotatedBeyondGracePeriod(rotatedAt time.Time) bool {
	return !rotatedAt.IsZero() && time.Since(rotatedAt) > RefreshTokenGracePeriod
}
