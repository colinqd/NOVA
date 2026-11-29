package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"sync"
	"testing"
	"time"
)

var testPrincipal = Principal{
	OrganizationID: "11111111-1111-4111-8111-111111111111",
	UserID:         "22222222-2222-4222-8222-222222222222",
}

type memoryStore struct {
	mu          sync.Mutex
	now         func() time.Time
	challenges  map[ID]Challenge
	idempotency map[string]ID
	jobs        map[ID]bool
	consumed    map[ID]bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		now:         time.Now,
		challenges:  make(map[ID]Challenge),
		idempotency: make(map[string]ID),
		jobs:        make(map[ID]bool),
		consumed:    make(map[ID]bool),
	}
}

func (m *memoryStore) CreateChallenge(_ context.Context, challenge Challenge, key string) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idem := challenge.OrganizationID + ":" + challenge.UserID + ":" + key
	if id, ok := m.idempotency[idem]; ok {
		existing := m.challenges[id]
		if m.consumed[id] || existing.ExpiresAtUnixMS <= uint64(m.now().UnixMilli()) || existing.SPKIHash != challenge.SPKIHash || existing.CSRHash != challenge.CSRHash {
			return Challenge{}, ErrIdempotencyConflict
		}
		return cloneChallenge(existing), nil
	}
	m.challenges[challenge.ID] = cloneChallenge(challenge)
	m.idempotency[idem] = challenge.ID
	return cloneChallenge(challenge), nil
}

func (m *memoryStore) GetChallenge(_ context.Context, _ Principal, id ID) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	challenge, ok := m.challenges[id]
	if !ok {
		return Challenge{}, ErrEnrollmentRejected
	}
	return cloneChallenge(challenge), nil
}

func (m *memoryStore) ConsumeAndEnqueue(_ context.Context, id ID, principal Principal, spkiHash, csrHash [32]byte, jobID ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	challenge, ok := m.challenges[id]
	if !ok || m.consumed[id] || !sameOwner(challenge, principal) ||
		challenge.ExpiresAtUnixMS <= uint64(m.now().UnixMilli()) ||
		challenge.SPKIHash != spkiHash || challenge.CSRHash != csrHash {
		return ErrEnrollmentRejected
	}
	m.consumed[id] = true
	m.jobs[jobID] = true
	return nil
}

func cloneChallenge(challenge Challenge) Challenge {
	challenge.SPKIDER = append([]byte(nil), challenge.SPKIDER...)
	return challenge
}

func testService(t *testing.T) (*Service, *memoryStore, *ecdsa.PrivateKey, []byte, time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "ignored-client-name"},
		DNSNames: []string{"client-controlled.example.invalid"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemoryStore()
	now := time.Date(2026, 11, 29, 12, 0, 0, 123000000, time.UTC)
	store.now = func() time.Time { return now }
	svc, err := New(store, "https://control.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	svc.clock = func() time.Time { return now }
	return svc, store, key, csrDER, now
}

func signTranscript(t *testing.T, key *ecdsa.PrivateKey, response ChallengeResponse) []byte {
	t.Helper()
	digest := sha256.Sum256(response.Transcript)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestEnrollmentChallengeAndOneTimeCompletion(t *testing.T) {
	svc, store, key, csrDER, _ := testService(t)
	response, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "request-001")
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Transcript) == 0 || response.ChallengeID == "" {
		t.Fatal("challenge response omitted transcript or challenge ID")
	}
	signature := signTranscript(t, key, response)
	jobID, err := svc.CompleteEnrollment(context.Background(), testPrincipal, response.ChallengeID, csrDER, signature)
	if err != nil {
		t.Fatalf("valid enrollment rejected: %v", err)
	}
	if !store.jobs[mustParseID(t, jobID)] {
		t.Fatal("issuance job was not enqueued")
	}
	if _, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "request-001"); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("completed idempotency key must not return a consumed challenge, got %v", err)
	}
	if _, err := svc.CompleteEnrollment(context.Background(), testPrincipal, response.ChallengeID, csrDER, signature); !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("replay must be rejected, got %v", err)
	}
}

func TestEnrollmentRejectsInvalidPlatform(t *testing.T) {
	svc, store, _, csrDER, _ := testService(t)
	if _, err := svc.CreateChallenge(context.Background(), testPrincipal, "ios-simulator-unknown", csrDER, "bad-platform"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown platform must be rejected, got %v", err)
	}
	if len(store.challenges) != 0 {
		t.Fatal("invalid platform must not persist a challenge")
	}
}

func TestEnrollmentRejectsWrongTenantAndUser(t *testing.T) {
	svc, _, key, csrDER, _ := testService(t)
	response, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "request-002")
	if err != nil {
		t.Fatal(err)
	}
	signature := signTranscript(t, key, response)
	wrong := testPrincipal
	wrong.OrganizationID = "33333333-3333-4333-8333-333333333333"
	if _, err := svc.CompleteEnrollment(context.Background(), wrong, response.ChallengeID, csrDER, signature); !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("wrong tenant must be rejected, got %v", err)
	}
	wrong = testPrincipal
	wrong.UserID = "44444444-4444-4444-8444-444444444444"
	if _, err := svc.CompleteEnrollment(context.Background(), wrong, response.ChallengeID, csrDER, signature); !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("wrong user must be rejected, got %v", err)
	}
}

func TestEnrollmentRejectsTamperedCSRAndSignature(t *testing.T) {
	svc, _, key, csrDER, _ := testService(t)
	response, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "request-003")
	if err != nil {
		t.Fatal(err)
	}
	signature := signTranscript(t, key, response)
	tamperedCSR := append([]byte(nil), csrDER...)
	tamperedCSR[len(tamperedCSR)-1] ^= 1
	if _, err := svc.CompleteEnrollment(context.Background(), testPrincipal, response.ChallengeID, tamperedCSR, signature); !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("tampered CSR must be rejected, got %v", err)
	}
	badSignature := append([]byte(nil), signature...)
	badSignature[len(badSignature)-1] ^= 1
	if _, err := svc.CompleteEnrollment(context.Background(), testPrincipal, response.ChallengeID, csrDER, badSignature); !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("tampered signature must be rejected, got %v", err)
	}
}

func TestEnrollmentRejectsExpiredChallenge(t *testing.T) {
	svc, _, key, csrDER, initial := testService(t)
	response, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "request-004")
	if err != nil {
		t.Fatal(err)
	}
	svc.clock = func() time.Time { return initial.Add(6 * time.Minute) }
	signature := signTranscript(t, key, response)
	if _, err := svc.CompleteEnrollment(context.Background(), testPrincipal, response.ChallengeID, csrDER, signature); !errors.Is(err, ErrEnrollmentRejected) {
		t.Fatalf("expired challenge must be rejected, got %v", err)
	}
}

func TestChallengeIdempotencyAndConflict(t *testing.T) {
	svc, _, _, csrDER, _ := testService(t)
	first, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "same-key")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "same-key")
	if err != nil {
		t.Fatal(err)
	}
	if first.ChallengeID != second.ChallengeID || first.Nonce != second.Nonce {
		t.Fatal("idempotent retry did not return original challenge")
	}

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "different-key"},
	}, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", otherCSR, "same-key"); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("reused idempotency key with different CSR must conflict, got %v", err)
	}
}

func TestConcurrentCompletionConsumesExactlyOnce(t *testing.T) {
	svc, store, key, csrDER, _ := testService(t)
	response, err := svc.CreateChallenge(context.Background(), testPrincipal, "android", csrDER, "request-race")
	if err != nil {
		t.Fatal(err)
	}
	signature := signTranscript(t, key, response)

	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.CompleteEnrollment(context.Background(), testPrincipal, response.ChallengeID, csrDER, signature)
			if err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("expected exactly one successful completion, got %d", successes)
	}
	if len(store.jobs) != 1 {
		t.Fatalf("expected exactly one issuance job, got %d", len(store.jobs))
	}
}

func mustParseID(t *testing.T, value string) ID {
	t.Helper()
	id, err := ParseID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
