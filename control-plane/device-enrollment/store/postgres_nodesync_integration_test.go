package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/nodesync"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/revocation"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestPostgresNodeRevocationSyncIntegration(t *testing.T) {
	if os.Getenv("NOVA_TEST_NODE_SYNC") != "1" {
		t.Skip("set NOVA_TEST_NODE_SYNC=1 after applying migration 0009")
	}
	dsn := os.Getenv("NOVA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NOVA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	ownerPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerPool.Close()
	if err := ownerPool.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	apiPool, err := newRolePool(ctx, dsn, "nova_api", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer apiPool.Close()
	nodePool, err := newRolePool(ctx, dsn, "nova_node_sync", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer nodePool.Close()

	var regionID, nodeID string
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	if err := ownerPool.QueryRow(ctx, `
INSERT INTO regions (code, display_name)
VALUES ($1, $2)
RETURNING id::text
`, "sync-"+suffix, "Node Sync Test Region").Scan(&regionID); err != nil {
		t.Fatal(err)
	}
	if err := ownerPool.QueryRow(ctx, `
INSERT INTO nodes (region_id, name, endpoint_host, status)
VALUES ($1, $2, 'sync.example.test', 'active')
RETURNING id::text
`, regionID, "node-sync-"+suffix).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}

	principal := createTestPrincipal(t, ctx, ownerPool)
	if _, err := ownerPool.Exec(ctx, `
INSERT INTO node_revocation_cursors (node_id, organization_id, last_sequence)
VALUES ($1, $2, 0)
`, nodeID, principal.OrganizationID); err != nil {
		t.Fatal(err)
	}
	nodePrincipal := nodesync.Principal{NodeID: nodeID, OrganizationID: principal.OrganizationID}

	// The node role has no ambient visibility and cannot mutate its cursor
	// directly; cursor advancement is only through guarded database functions.
	var visible int
	if err := nodePool.QueryRow(ctx, "SELECT count(*) FROM device_state_events").Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if visible != 0 {
		t.Fatalf("node role saw %d events without tenant/node context", visible)
	}
	if _, err := nodePool.Exec(ctx, "UPDATE node_revocation_cursors SET last_sequence = 999"); err == nil {
		t.Fatal("nova_node_sync unexpectedly has direct cursor UPDATE privilege")
	}

	pgStore, err := NewPostgresStore(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	revoker, err := revocation.New(pgStore)
	if err != nil {
		t.Fatal(err)
	}
	syncStore, err := NewPostgresNodeSyncStore(nodePool)
	if err != nil {
		t.Fatal(err)
	}
	syncService, err := nodesync.New(syncStore)
	if err != nil {
		t.Fatal(err)
	}

	deviceOne := createRevocableDevice(t, ctx, ownerPool, principal, "node-sync-one", false)
	if _, err := revoker.RevokeDevice(ctx, principal, deviceOne, "lost_device", "sync-request-1", "sync-revoke-1"); err != nil {
		t.Fatalf("revoke first device: %v", err)
	}

	if _, err := syncService.AcknowledgeEvents(ctx, nodePrincipal, 1); !errors.Is(err, nodesync.ErrAckNotOffered) {
		t.Fatalf("ack before fetch error=%v, want ErrAckNotOffered", err)
	}
	batch, err := syncService.FetchEvents(ctx, nodePrincipal, 1)
	if err != nil {
		t.Fatalf("fetch first event: %v", err)
	}
	if len(batch.Events) != 1 || batch.Events[0].Action != "device_revoked" ||
		batch.Events[0].DeviceID != deviceOne || batch.OfferedThrough != 1 || !batch.Stale {
		t.Fatalf("unexpected initial batch: %+v", batch)
	}
	cursor, err := syncService.AcknowledgeEvents(ctx, nodePrincipal, batch.OfferedThrough)
	if err != nil {
		t.Fatalf("ack first event: %v", err)
	}
	if cursor.LastSequence != 1 || cursor.CurrentSequence != 1 || cursor.Stale {
		t.Fatalf("unexpected cursor after first ack: %+v", cursor)
	}
	if _, err := syncService.AcknowledgeEvents(ctx, nodePrincipal, 0); !errors.Is(err, nodesync.ErrCursorRegression) {
		t.Fatalf("cursor regression error=%v, want ErrCursorRegression", err)
	}

	deviceTwo := createRevocableDevice(t, ctx, ownerPool, principal, "node-sync-two", false)
	if _, err := revoker.RevokeDevice(ctx, principal, deviceTwo, "suspected_compromise", "sync-request-2", "sync-revoke-2"); err != nil {
		t.Fatalf("revoke second device: %v", err)
	}
	batch, err = syncService.FetchEvents(ctx, nodePrincipal, 1)
	if err != nil {
		t.Fatalf("fetch second event: %v", err)
	}
	if len(batch.Events) != 1 || batch.Events[0].Sequence != 2 || batch.Events[0].DeviceID != deviceTwo {
		t.Fatalf("unexpected second batch: %+v", batch)
	}
	if _, err := syncService.AcknowledgeEvents(ctx, nodePrincipal, 2); err != nil {
		t.Fatalf("ack second event: %v", err)
	}

	// A node assigned to organization A cannot use its node identity to read
	// organization B's event stream.
	otherTenant := createTestPrincipal(t, ctx, ownerPool)
	otherPrincipal := nodesync.Principal{NodeID: nodeID, OrganizationID: otherTenant.OrganizationID}
	if _, err := syncService.FetchEvents(ctx, otherPrincipal, 10); !errors.Is(err, nodesync.ErrNodeUnauthorized) {
		t.Fatalf("cross-tenant node sync error=%v, want unauthorized", err)
	}

	// Freshness requires both a recent acknowledgement and a cursor at the
	// current event head. A stale acknowledgement is reported fail-closed.
	if _, err := ownerPool.Exec(ctx, `
UPDATE node_revocation_cursors
SET last_applied_at = clock_timestamp() - interval '6 minutes'
WHERE node_id = $1 AND organization_id = $2
`, nodeID, principal.OrganizationID); err != nil {
		t.Fatal(err)
	}
	batch, err = syncService.FetchEvents(ctx, nodePrincipal, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !batch.Stale || len(batch.Events) != 0 {
		t.Fatalf("stale cursor batch=%+v, want stale heartbeat-only batch", batch)
	}
	cursor, err = syncService.AcknowledgeEvents(ctx, nodePrincipal, 2)
	if err != nil || cursor.Stale {
		t.Fatalf("heartbeat acknowledgement cursor=%+v error=%v", cursor, err)
	}

	// Simulate a corrupted/missing event sequence; the node must not advance
	// across the hole and must receive a cursor-gap error.
	if _, err := ownerPool.Exec(ctx, `
UPDATE organization_device_event_counters
SET last_sequence = last_sequence + 1
WHERE organization_id = $1
`, principal.OrganizationID); err != nil {
		t.Fatal(err)
	}
	if _, err := syncService.FetchEvents(ctx, nodePrincipal, 10); !errors.Is(err, nodesync.ErrCursorGap) {
		t.Fatalf("event gap error=%v, want ErrCursorGap", err)
	}

	// Transaction-local node and tenant GUCs must not leak back into the pool.
	connections := make([]*pgxpool.Conn, 0, 2)
	for i := 0; i < 2; i++ {
		conn, err := nodePool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		connections = append(connections, conn)
	}
	for _, conn := range connections {
		var nodeGUC, orgGUC string
		if err := conn.QueryRow(ctx, "SELECT COALESCE(current_setting('nova.node_id', true), ''), COALESCE(current_setting('nova.organization_id', true), '')").Scan(&nodeGUC, &orgGUC); err != nil {
			t.Fatal(err)
		}
		if nodeGUC != "" || orgGUC != "" {
			t.Fatalf("node context leaked into pooled connection: node=%q org=%q", nodeGUC, orgGUC)
		}
		conn.Release()
	}
}

func newRolePool(ctx context.Context, dsn, role string, maxConns int32) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	config.MaxConns = maxConns
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+role)
		return err
	}
	return pgxpool.NewWithConfig(ctx, config)
}
