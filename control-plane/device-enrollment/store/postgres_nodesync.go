package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/nodesync"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

type PostgresNodeSyncStore struct {
	pool *pgxpool.Pool
}

func NewPostgresNodeSyncStore(pool *pgxpool.Pool) (*PostgresNodeSyncStore, error) {
	if pool == nil {
		return nil, errors.New("nil PostgreSQL node-sync pool")
	}
	return &PostgresNodeSyncStore{pool: pool}, nil
}

var _ nodesync.Store = (*PostgresNodeSyncStore)(nil)

func beginNodeSyncTx(ctx context.Context, pool *pgxpool.Pool, principal nodesync.Principal) (pgx.Tx, error) {
	if _, err := service.ParseID(principal.NodeID); err != nil {
		return nil, nodesync.ErrInvalidRequest
	}
	if _, err := service.ParseID(principal.OrganizationID); err != nil {
		return nil, nodesync.ErrInvalidRequest
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
SELECT
  set_config('nova.node_id', $1, true),
  set_config('nova.organization_id', $2, true)
`, principal.NodeID, principal.OrganizationID); err != nil {
		_ = tx.Rollback(context.Background())
		return nil, fmt.Errorf("establish node synchronization context: %w", err)
	}
	return tx, nil
}

func nullableTime(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time
	return &result
}

func mapNodeSyncDatabaseError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case "42501":
		return nodesync.ErrNodeUnauthorized
	case "P0001":
		return nodesync.ErrAckNotOffered
	case "P0002":
		return nodesync.ErrCursorGap
	case "P0003":
		return nodesync.ErrCursorRegression
	case "P0004":
		return nodesync.ErrCursorAhead
	default:
		return err
	}
}

// FetchEvents returns one contiguous event page and records the highest
// sequence offered to this node through guarded database functions.
func (s *PostgresNodeSyncStore) FetchEvents(ctx context.Context, principal nodesync.Principal, limit int) (nodesync.Batch, error) {
	if limit < 1 || limit > nodesync.MaxPageSize {
		return nodesync.Batch{}, nodesync.ErrInvalidRequest
	}
	tx, err := beginNodeSyncTx(ctx, s.pool, principal)
	if err != nil {
		return nodesync.Batch{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var lastSequence, offeredSequence, currentSequence int64
	var lastApplied pgtype.Timestamptz
	var stale bool
	err = tx.QueryRow(ctx, `
SELECT last_sequence, offered_sequence, current_sequence, last_applied_at, stale
FROM public.nova_lock_node_revocation_cursor($1, $2)
`, principal.NodeID, principal.OrganizationID).Scan(
		&lastSequence, &offeredSequence, &currentSequence, &lastApplied, &stale,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nodesync.Batch{}, nodesync.ErrNodeUnauthorized
		}
		return nodesync.Batch{}, fmt.Errorf("lock node revocation cursor: %w", mapNodeSyncDatabaseError(err))
	}

	rows, err := tx.Query(ctx, `
SELECT event_id::text, sequence, device_id::text, action, reason_code,
       request_id, metadata, created_at
FROM public.device_state_events
WHERE organization_id = $1
  AND sequence > $2
  AND sequence <= $3
ORDER BY sequence
LIMIT $4
`, principal.OrganizationID, lastSequence, currentSequence, limit+1)
	if err != nil {
		return nodesync.Batch{}, fmt.Errorf("query node revocation events: %w", mapNodeSyncDatabaseError(err))
	}

	events := make([]nodesync.Event, 0, limit+1)
	for rows.Next() {
		var event nodesync.Event
		var eventID, deviceID string
		var metadata []byte
		if err := rows.Scan(
			&eventID, &event.Sequence, &deviceID, &event.Action,
			&event.ReasonCode, &event.RequestID, &metadata, &event.CreatedAt,
		); err != nil {
			rows.Close()
			return nodesync.Batch{}, fmt.Errorf("scan node revocation event: %w", err)
		}
		event.EventID = eventID
		event.DeviceID = deviceID
		event.Metadata = append(json.RawMessage(nil), metadata...)
		events = append(events, event)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return nodesync.Batch{}, fmt.Errorf("iterate node revocation events: %w", rowsErr)
	}

	hasMore := len(events) > limit
	if hasMore {
		events = events[:limit]
	}
	expected := lastSequence + 1
	for _, event := range events {
		if event.Sequence != expected {
			return nodesync.Batch{}, nodesync.ErrCursorGap
		}
		expected++
	}
	if len(events) == 0 && lastSequence < currentSequence {
		return nodesync.Batch{}, nodesync.ErrCursorGap
	}
	if !hasMore && len(events) > 0 && events[len(events)-1].Sequence < currentSequence {
		return nodesync.Batch{}, nodesync.ErrCursorGap
	}

	offeredThrough := lastSequence
	if len(events) > 0 {
		offeredThrough = events[len(events)-1].Sequence
		if offeredThrough > offeredSequence {
			if _, err := tx.Exec(ctx, `
SELECT public.nova_offer_node_revocation_events($1, $2, $3)
`, principal.NodeID, principal.OrganizationID, offeredThrough); err != nil {
				return nodesync.Batch{}, fmt.Errorf("record offered node event sequence: %w", mapNodeSyncDatabaseError(err))
			}
		}
	}

	batch := nodesync.Batch{
		AfterSequence:   lastSequence,
		CurrentSequence: currentSequence,
		OfferedThrough:  offeredThrough,
		HasMore:         hasMore,
		Stale:           stale,
		LastAppliedAt:   nullableTime(lastApplied),
		Events:          events,
	}
	if err := tx.Commit(ctx); err != nil {
		return nodesync.Batch{}, fmt.Errorf("commit node event fetch: %w", err)
	}
	return batch, nil
}

// AcknowledgeEvents advances only through a previously offered, contiguous
// event sequence. The database function owns cursor mutation and validates
// both the offered bound and every intervening sequence.
func (s *PostgresNodeSyncStore) AcknowledgeEvents(ctx context.Context, principal nodesync.Principal, throughSequence int64) (nodesync.Cursor, error) {
	if throughSequence < 0 {
		return nodesync.Cursor{}, nodesync.ErrInvalidRequest
	}
	tx, err := beginNodeSyncTx(ctx, s.pool, principal)
	if err != nil {
		return nodesync.Cursor{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var cursor nodesync.Cursor
	var lastApplied pgtype.Timestamptz
	err = tx.QueryRow(ctx, `
SELECT last_sequence, offered_sequence, current_sequence, last_applied_at, stale
FROM public.nova_ack_node_revocation_events($1, $2, $3)
`, principal.NodeID, principal.OrganizationID, throughSequence).Scan(
		&cursor.LastSequence, &cursor.OfferedSequence, &cursor.CurrentSequence,
		&lastApplied, &cursor.Stale,
	)
	if err != nil {
		return nodesync.Cursor{}, fmt.Errorf("acknowledge node revocation events: %w", mapNodeSyncDatabaseError(err))
	}
	cursor.LastAppliedAt = nullableTime(lastApplied)
	if err := tx.Commit(ctx); err != nil {
		return nodesync.Cursor{}, fmt.Errorf("commit node event acknowledgement: %w", err)
	}
	return cursor, nil
}
