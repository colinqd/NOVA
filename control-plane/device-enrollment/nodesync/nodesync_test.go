package nodesync

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

type fakeStore struct {
	batch      Batch
	cursor     Cursor
	err        error
	fetchCalls int
	ackCalls   int
}

func (f *fakeStore) FetchEvents(_ context.Context, _ Principal, _ int) (Batch, error) {
	f.fetchCalls++
	return f.batch, f.err
}

func (f *fakeStore) AcknowledgeEvents(_ context.Context, _ Principal, _ int64) (Cursor, error) {
	f.ackCalls++
	return f.cursor, f.err
}

func validPrincipal() Principal {
	return Principal{
		NodeID:         "11111111-1111-4111-8111-111111111111",
		OrganizationID: "22222222-2222-4222-8222-222222222222",
	}
}

func TestFetchEventsValidatesAndChecksContiguousBatch(t *testing.T) {
	store := &fakeStore{batch: Batch{
		AfterSequence: 0, CurrentSequence: 2, OfferedThrough: 2,
		Events: []Event{
			{EventID: "33333333-3333-4333-8333-333333333333", Sequence: 1, DeviceID: "44444444-4444-4444-8444-444444444444", Metadata: json.RawMessage("{}")},
			{EventID: "55555555-5555-4555-8555-555555555555", Sequence: 2, DeviceID: "66666666-6666-4666-8666-666666666666", Metadata: json.RawMessage("{}")},
		},
	}}
	svc, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := svc.FetchEvents(context.Background(), validPrincipal(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Events) != 2 || batch.OfferedThrough != 2 || store.fetchCalls != 1 {
		t.Fatalf("batch=%+v calls=%d", batch, store.fetchCalls)
	}
}

func TestFetchEventsRejectsInvalidInputsAndSequenceGaps(t *testing.T) {
	store := &fakeStore{batch: Batch{AfterSequence: 0, CurrentSequence: 2, OfferedThrough: 2}}
	svc, _ := New(store)
	principal := validPrincipal()
	if _, err := svc.FetchEvents(context.Background(), principal, 0); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("zero limit error=%v", err)
	}
	principal.NodeID = "not-a-uuid"
	if _, err := svc.FetchEvents(context.Background(), principal, 1); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid node error=%v", err)
	}
	principal = validPrincipal()
	if _, err := svc.FetchEvents(context.Background(), principal, 1); !errors.Is(err, ErrCursorGap) {
		t.Fatalf("missing events error=%v, want cursor gap", err)
	}
}

func TestAcknowledgeEventsValidatesPrincipalAndSequence(t *testing.T) {
	store := &fakeStore{cursor: Cursor{LastSequence: 3}}
	svc, _ := New(store)
	if _, err := svc.AcknowledgeEvents(context.Background(), validPrincipal(), -1); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("negative sequence error=%v", err)
	}
	cursor, err := svc.AcknowledgeEvents(context.Background(), validPrincipal(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if cursor.LastSequence != 3 || store.ackCalls != 1 {
		t.Fatalf("cursor=%+v calls=%d", cursor, store.ackCalls)
	}
}

func TestIsFreshRequiresRecentNonFutureAcknowledgement(t *testing.T) {
	now := time.Now()
	recent := now.Add(-4 * time.Minute)
	stale := now.Add(-6 * time.Minute)
	future := now.Add(time.Minute)
	if !IsFresh(&recent, 4, 4, now, DefaultFreshnessAge) {
		t.Fatal("four-minute-old acknowledgement should be fresh")
	}
	if IsFresh(&stale, 4, 4, now, DefaultFreshnessAge) {
		t.Fatal("six-minute-old acknowledgement should be stale")
	}
	if IsFresh(&future, 4, 4, now, DefaultFreshnessAge) {
		t.Fatal("future acknowledgement should be stale")
	}
	if IsFresh(nil, 4, 4, now, DefaultFreshnessAge) {
		t.Fatal("missing acknowledgement should be stale")
	}
	if IsFresh(&recent, 3, 4, now, DefaultFreshnessAge) {
		t.Fatal("a node behind the event head must be stale even with a recent acknowledgement")
	}
}
