// Package nodesync provides the trusted control-plane core for node event sync.
// The Principal must be derived from a successfully authenticated node mTLS
// certificate; it must never be populated from request JSON or headers.
package nodesync

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

const (
	DefaultMaxPageSize  = 100
	MaxPageSize         = 500
	DefaultFreshnessAge = 5 * time.Minute
)

var (
	ErrInvalidRequest   = errors.New("invalid node synchronization request")
	ErrNodeUnauthorized = errors.New("node is not authorized for this organization")
	ErrCursorGap        = errors.New("node revocation cursor gap detected")
	ErrCursorAhead      = errors.New("node revocation cursor is ahead of the event stream")
	ErrCursorRegression = errors.New("node acknowledgement would regress its cursor")
	ErrAckNotOffered    = errors.New("node cannot acknowledge events that were not offered")
)

type Principal struct {
	NodeID         string
	OrganizationID string
}

type Event struct {
	EventID    string
	Sequence   int64
	DeviceID   string
	Action     string
	ReasonCode string
	RequestID  string
	Metadata   json.RawMessage
	CreatedAt  time.Time
}

type Batch struct {
	AfterSequence   int64
	CurrentSequence int64
	OfferedThrough  int64
	HasMore         bool
	Stale           bool
	LastAppliedAt   *time.Time
	Events          []Event
}

type Cursor struct {
	LastSequence    int64
	OfferedSequence int64
	CurrentSequence int64
	LastAppliedAt   *time.Time
	Stale           bool
}

type Store interface {
	FetchEvents(ctx context.Context, principal Principal, limit int) (Batch, error)
	AcknowledgeEvents(ctx context.Context, principal Principal, throughSequence int64) (Cursor, error)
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

// FetchEvents returns the next contiguous event page for an authenticated
// node/tenant mapping. Stale is true when no successful acknowledgement has
// refreshed last_applied_at within the five-minute policy window.
func (s *Service) FetchEvents(ctx context.Context, principal Principal, limit int) (Batch, error) {
	if err := validatePrincipal(principal); err != nil || limit < 1 || limit > MaxPageSize {
		return Batch{}, ErrInvalidRequest
	}
	batch, err := s.store.FetchEvents(ctx, principal, limit)
	if err != nil {
		return Batch{}, err
	}
	if batch.AfterSequence < 0 || batch.CurrentSequence < batch.AfterSequence ||
		batch.OfferedThrough > batch.CurrentSequence ||
		batch.OfferedThrough < batch.AfterSequence || len(batch.Events) > limit {
		return Batch{}, ErrCursorGap
	}
	if batch.HasMore && batch.OfferedThrough >= batch.CurrentSequence {
		return Batch{}, ErrCursorGap
	}
	if !batch.HasMore && batch.OfferedThrough < batch.CurrentSequence {
		return Batch{}, ErrCursorGap
	}
	expected := batch.AfterSequence + 1
	for _, event := range batch.Events {
		if event.Sequence != expected {
			return Batch{}, ErrCursorGap
		}
		if _, err := service.ParseID(event.EventID); err != nil {
			return Batch{}, ErrCursorGap
		}
		if _, err := service.ParseID(event.DeviceID); err != nil {
			return Batch{}, ErrCursorGap
		}
		expected++
	}
	if len(batch.Events) == 0 {
		if batch.OfferedThrough != batch.AfterSequence || batch.AfterSequence < batch.CurrentSequence {
			return Batch{}, ErrCursorGap
		}
	} else if batch.OfferedThrough != batch.Events[len(batch.Events)-1].Sequence {
		return Batch{}, ErrCursorGap
	}
	return batch, nil
}

// AcknowledgeEvents advances only through a sequence previously offered to
// this node. The store verifies every intervening sequence exists and updates
// last_applied_at using the database clock. Acknowledging the current cursor
// is allowed as a heartbeat when the node has no new events.
func (s *Service) AcknowledgeEvents(ctx context.Context, principal Principal, throughSequence int64) (Cursor, error) {
	if err := validatePrincipal(principal); err != nil || throughSequence < 0 {
		return Cursor{}, ErrInvalidRequest
	}
	return s.store.AcknowledgeEvents(ctx, principal, throughSequence)
}

func validatePrincipal(principal Principal) error {
	if _, err := service.ParseID(principal.NodeID); err != nil {
		return ErrInvalidRequest
	}
	if _, err := service.ParseID(principal.OrganizationID); err != nil {
		return ErrInvalidRequest
	}
	return nil
}

func IsFresh(lastAppliedAt *time.Time, lastSequence, currentSequence int64, now time.Time, maxAge time.Duration) bool {
	if lastSequence < currentSequence || lastAppliedAt == nil || maxAge <= 0 || now.Before(*lastAppliedAt) {
		return false
	}
	return now.Sub(*lastAppliedAt) <= maxAge
}
