// Package revocation implements authenticated device revocation.
package revocation

import (
	"context"
	"errors"
	"strings"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

var (
	ErrInvalidRequest      = errors.New("invalid device revocation request")
	ErrIdempotencyConflict = errors.New("device revocation idempotency key conflict")
	ErrInvalidStoreResult  = errors.New("invalid device revocation store result")
)

type Result struct {
	EventSequence int64
	Changed       bool
}

type Store interface {
	RevokeDevice(
		ctx context.Context,
		principal service.Principal,
		deviceID service.ID,
		reasonCode string,
		requestID string,
		idempotencyKey string,
	) (Result, error)
}

type Service struct {
	store Store
}

func New(store Store) (*Service, error) {
	if store == nil {
		return nil, ErrInvalidRequest
	}
	return &Service{store: store}, nil
}

// RevokeDevice revokes every active credential for a device in the caller's
// tenant. The caller must be an authenticated principal; the database
// rechecks active membership and owner/admin authorization transactionally.
func (s *Service) RevokeDevice(
	ctx context.Context,
	principal service.Principal,
	deviceID string,
	reasonCode string,
	requestID string,
	idempotencyKey string,
) (Result, error) {
	if _, err := service.ParseID(principal.OrganizationID); err != nil {
		return Result{}, ErrInvalidRequest
	}
	if _, err := service.ParseID(principal.UserID); err != nil {
		return Result{}, ErrInvalidRequest
	}
	parsedDeviceID, err := service.ParseID(deviceID)
	if err != nil {
		return Result{}, ErrInvalidRequest
	}
	if !validReason(reasonCode) || !validToken(requestID) || !validToken(idempotencyKey) {
		return Result{}, ErrInvalidRequest
	}
	result, err := s.store.RevokeDevice(ctx, principal, parsedDeviceID, reasonCode, requestID, idempotencyKey)
	if err != nil {
		return Result{}, err
	}
	if result.EventSequence < 1 {
		return Result{}, ErrInvalidStoreResult
	}
	return result, nil
}

func validReason(reason string) bool {
	switch reason {
	case "user_requested", "lost_device", "admin_action", "suspected_compromise", "account_recovery":
		return true
	default:
		return false
	}
}

func validToken(value string) bool {
	if len(value) == 0 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return false
	}
	return true
}
