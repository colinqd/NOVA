package revocation

import (
	"context"
	"errors"
	"testing"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

type fakeStore struct {
	result Result
	err    error
	calls  int
}

func (f *fakeStore) RevokeDevice(_ context.Context, _ service.Principal, _ service.ID, _, _, _ string) (Result, error) {
	f.calls++
	return f.result, f.err
}

func TestRevokeDeviceValidatesRequestAndDelegates(t *testing.T) {
	store := &fakeStore{result: Result{EventSequence: 9, Changed: true}}
	svc, err := New(store)
	if err != nil {
		t.Fatal(err)
	}
	principal := service.Principal{
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		UserID:         "22222222-2222-4222-8222-222222222222",
	}
	result, err := svc.RevokeDevice(context.Background(), principal,
		"33333333-3333-4333-8333-333333333333",
		"lost_device", "request-1", "revoke-1")
	if err != nil {
		t.Fatal(err)
	}
	if result.EventSequence != 9 || !result.Changed || store.calls != 1 {
		t.Fatalf("result=%+v calls=%d", result, store.calls)
	}
}

func TestRevokeDeviceRejectsMalformedInputs(t *testing.T) {
	store := &fakeStore{result: Result{EventSequence: 1}}
	svc, _ := New(store)
	principal := service.Principal{
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		UserID:         "22222222-2222-4222-8222-222222222222",
	}
	cases := []struct {
		name, device, reason, requestID, idempotency string
	}{
		{"bad device", "not-a-uuid", "lost_device", "r1", "i1"},
		{"unknown reason", "33333333-3333-4333-8333-333333333333", "unknown", "r1", "i1"},
		{"empty request", "33333333-3333-4333-8333-333333333333", "lost_device", "", "i1"},
		{"unsafe idempotency", "33333333-3333-4333-8333-333333333333", "lost_device", "r1", "bad key"},
		{"upper case UUID", "33333333-3333-4333-8333-33333333333A", "lost_device", "r1", "i1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.RevokeDevice(context.Background(), principal, tc.device, tc.reason, tc.requestID, tc.idempotency); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error=%v, want ErrInvalidRequest", err)
			}
		})
	}
	if store.calls != 0 {
		t.Fatalf("invalid requests reached store %d times", store.calls)
	}
}

func TestRevokeDevicePropagatesIdempotencyConflict(t *testing.T) {
	store := &fakeStore{err: ErrIdempotencyConflict}
	svc, _ := New(store)
	principal := service.Principal{
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		UserID:         "22222222-2222-4222-8222-222222222222",
	}
	_, err := svc.RevokeDevice(context.Background(), principal,
		"33333333-3333-4333-8333-333333333333", "user_requested", "r1", "i1")
	if !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("error=%v, want ErrIdempotencyConflict", err)
	}
}

func TestRevokeDeviceRejectsInvalidStoreResult(t *testing.T) {
	store := &fakeStore{result: Result{}}
	svc, _ := New(store)
	principal := service.Principal{
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		UserID:         "22222222-2222-4222-8222-222222222222",
	}
	_, err := svc.RevokeDevice(context.Background(), principal,
		"33333333-3333-4333-8333-333333333333", "user_requested", "r1", "i1")
	if !errors.Is(err, ErrInvalidStoreResult) {
		t.Fatalf("error=%v, want ErrInvalidStoreResult", err)
	}
}
