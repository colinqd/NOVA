package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"time"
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

// FetchEvents returns one contiguous event page and records the highest
// sequence offered to this node. Cursor locking serializes fetch and ack.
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
	var fresh bool
	err = tx.QueryRow(ctx, `
SELECT c.last_sequence, c.offered_sequence, c.last_applied_at,
       COALESCE(ec.last_sequence, 0),
       (c.last_sequence = COALESCE(ec.last_sequence, 0)
         AND c.last_applied_at IS NOT NULL
         AND c.last_applied_at >= clock_timestamp() - interval '5 minutes')
FROM public.nodes AS n
JOIN public.organizations AS o ON o.id = $2
JOIN public.node_revocation_cursors AS c
  ON c.node_id = n.id AND c.organization_id = o.id
LEFT JOIN public.organization_device_event_counters AS ec
  ON ec.organization_id = o.id
WHERE n.id = $1
  AND n.status = 'active'
  AND o.status = 'active'
FOR UPDATE OF c
`, principal.NodeID, principal.OrganizationID).Scan(
		&lastSequence, &offeredSequence, &lastApplied, &currentSequence, &fresh,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nodesync.Batch{}, nodesync.ErrNodeUnauthorized
	}
	if err != nil {
		return nodesync.Batch{}, fmt.Errorf("load node revocation cursor: %w", err)
	}
	if lastSequence > currentSequence {
		return nodesync.Batch{}, nodesync.ErrCursorAhead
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
		return nodesync.Batch{}, fmt.Errorf("query node revocation events: %w", err)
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

	offeredThrough := lastSequence
	if len(events) > 0 {
		offeredThrough = events[len(events)-1].Sequence
		if offeredThrough > offeredSequence {
			if _, err := tx.Exec(ctx, `
UPDATE public.node_revocation_cursors
SET offered_sequence = $3,
    offered_at = clock_timestamp(),
    updated_at = clock_timestamp()
WHERE node_id = $1 AND organization_id = $2
`, principal.NodeID, principal.OrganizationID, offeredThrough); err != nil {
				return nodesync.Batch{}, fmt.Errorf("record offered node event sequence: %w", err)
			}
		}
	}

	batch := nodesync.Batch{
		AfterSequence: lastSequence,
		CurrentSequence: currentSequence,
		OfferedThrough: offeredThrough,
		HasMore: hasMore,
		Stale: !fresh,
		LastAppliedAt: nullableTime(lastApplied),
		Events: events,
	}
	if err := tx.Commit(ctx); err != nil {
		return nodesync.Batch{}, fmt.Errorf("commit node event fetch: %w", err)
	}
	return batch, nil
}

// AcknowledgeEvents advances the node cursor only through a previously
// offered, contiguous event sequence. Equal-sequence acknowledgements refresh
// the heartbeat without skipping any events.
func (s *PostgresNodeSyncStore) AcknowledgeEvents(ctx context.Context, principal nodesync.Principal, throughSequence int64) (nodesync.Cursor, error) {
	if throughSequence < 0 {
		return nodesync.Cursor{}, nodesync.ErrInvalidRequest
	}
	tx, err := beginNodeSyncTx(ctx, s.pool, principal)
	if err != nil {
		return nodesync.Cursor{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var lastSequence, offeredSequence, currentSequence int64
	err = tx.QueryRow(ctx, `
SELECT c.last_sequence, c.offered_sequence, COALESCE(ec.last_sequence, 0)
FROM public.nodes AS n
JOIN public.organizations AS o ON o.id = $2
JOIN public.node_revocation_cursors AS c
  ON c.node_id = n.id AND c.organization_id = o.id
LEFT JOIN public.organization_device_event_counters AS ec
  ON ec.organization_id = o.id
WHERE n.id = $1
  AND n.status = 'active'
  AND o.status = 'active'
FOR UPDATE OF c
`, principal.NodeID, principal.OrganizationID).Scan(
		&lastSequence, &offeredSequence, &currentSequence,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nodesync.Cursor{}, nodesync.ErrNodeUnauthorized
	}
	if err != nil {
		return nodesync.Cursor{}, fmt.Errorf("load node cursor for acknowledgement: %w", err)
	}
	if throughSequence < lastSequence {
		return nodesync.Cursor{}, nodesync.ErrCursorRegression
	}
	if throughSequence > offeredSequence {
		return nodesync.Cursor{}, nodesync.ErrAckNotOffered
	}
	if throughSequence > currentSequence {
		return nodesync.Cursor{}, nodesync.ErrCursorAhead
	}
	if throughSequence > lastSequence {
		var count int64
		err := tx.QueryRow(ctx, `
SELECT count(*)
FROM public.device_state_events
WHERE organization_id = $1
  AND sequence > $2
  AND sequence <= $3
`, principal.OrganizationID, lastSequence, throughSequence).Scan(&count)
		if err != nil {
			return nodesync.Cursor{}, fmt.Errorf("verify acknowledged event range: %w", err)
		}
		if count != throughSequence-lastSequence {
			return nodesync.Cursor{}, nodesync.ErrCursorGap
		}
	}

	var updated nodesync.Cursor
	var lastApplied pgtype.Timestamptz
	err = tx.QueryRow(ctx, `
UPDATE public.node_revocation_cursors
SET last_sequence = $3,
    last_applied_at = clock_timestamp(),
    updated_at = clock_timestamp()
WHERE node_id = $1 AND organization_id = $2
RETURNING last_sequence, offered_sequence, last_applied_at
`, principal.NodeID, principal.OrganizationID, throughSequence).Scan(
		&updated.LastSequence, &updated.OfferedSequence, &lastApplied,
	)
	if err != nil {
		return nodesync.Cursor{}, fmt.Errorf("advance node revocation cursor: %w", err)
	}
	updated.CurrentSequence = currentSequence
	updated.LastAppliedAt = nullableTime(lastApplied)
	updated.Stale = throughSequence < currentSequence
	if err := tx.Commit(ctx); err != nil {
		return nodesync.Cursor{}, fmt.Errorf("commit node event acknowledgement: %w", err)
	}
	return updated, nil
}
