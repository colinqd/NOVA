package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

type memoryStore struct {
	challenges  map[string]service.Challenge
	idempotency map[string]string
	consumed    bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{challenges: make(map[string]service.Challenge), idempotency: make(map[string]string)}
}

func (m *memoryStore) CreateChallenge(_ context.Context, challenge service.Challenge, key string) (service.Challenge, error) {
	if existingID, ok := m.idempotency[key]; ok {
		existing := m.challenges[existingID]
		if existing.CSRHash != challenge.CSRHash || existing.SPKIHash != challenge.SPKIHash {
			return service.Challenge{}, service.ErrIdempotencyConflict
		}
		return existing, nil
	}
	m.challenges[challenge.ID.String()] = challenge
	m.idempotency[key] = challenge.ID.String()
	return challenge, nil
}

func (m *memoryStore) GetChallenge(_ context.Context, _ service.Principal, id service.ID) (service.Challenge, error) {
	challenge, ok := m.challenges[id.String()]
	if !ok {
		return service.Challenge{}, service.ErrEnrollmentRejected
	}
	return challenge, nil
}

func (m *memoryStore) ConsumeAndEnqueue(_ context.Context, id service.ID, principal service.Principal, spkiHash, csrHash [32]byte, _ service.ID) error {
	challenge, ok := m.challenges[id.String()]
	if !ok || challenge.OrganizationID != principal.OrganizationID || challenge.UserID != principal.UserID ||
		challenge.SPKIHash != spkiHash || challenge.CSRHash != csrHash || m.consumed {
		return service.ErrEnrollmentRejected
	}
	m.consumed = true
	return nil
}

type fixedLimiter struct {
	allow bool
	err   error
}

func (l fixedLimiter) Allow(context.Context, service.Principal, string) (bool, error) {
	return l.allow, l.err
}

func challengePathFor(principal service.Principal) string {
	return "/v1/organizations/" + principal.OrganizationID + "/device-enrollment/challenges"
}

func completionPathFor(principal service.Principal) string {
	return "/v1/organizations/" + principal.OrganizationID + "/device-enrollment/completions"
}

func testPrincipal() service.Principal {
	return service.Principal{
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		UserID:         "22222222-2222-4222-8222-222222222222",
	}
}

func testHandler(t *testing.T, limiter RateLimiter) (*Handler, *memoryStore, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemoryStore()
	enrollment, err := service.New(store, "https://control.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(enrollment, limiter)
	if err != nil {
		t.Fatal(err)
	}
	return handler, store, key, csrDER
}

func TestHandlerChallengeAndCompletionFlow(t *testing.T) {
	handler, store, key, csrDER := testHandler(t, fixedLimiter{allow: true})
	principal := testPrincipal()

	challengeBody, err := json.Marshal(challengeRequest{
		Platform: "linux",
		CSRDER:   base64.StdEncoding.EncodeToString(csrDER),
	})
	if err != nil {
		t.Fatal(err)
	}
	challengeRequest := httptest.NewRequest(http.MethodPost, challengePathFor(principal), bytes.NewReader(challengeBody))
	challengeRequest.Header.Set("Content-Type", "application/json")
	challengeRequest.Header.Set("Idempotency-Key", "http-api-test-001")
	challengeRequest = challengeRequest.WithContext(WithPrincipal(challengeRequest.Context(), principal))
	challengeRecorder := httptest.NewRecorder()
	handler.ServeHTTP(challengeRecorder, challengeRequest)
	if challengeRecorder.Code != http.StatusCreated {
		t.Fatalf("challenge status = %d, body=%s", challengeRecorder.Code, challengeRecorder.Body.String())
	}
	var challenge challengeResponse
	if err := json.Unmarshal(challengeRecorder.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	transcript, err := base64.StdEncoding.DecodeString(challenge.Transcript)
	if err != nil || len(transcript) == 0 || challenge.ChallengeID == "" || challenge.DeviceID == "" || challenge.KeyID == "" {
		t.Fatalf("invalid challenge response: %+v err=%v", challenge, err)
	}

	digest := sha256.Sum256(transcript)
	proof, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	completionBody, err := json.Marshal(completionRequest{
		ChallengeID: challenge.ChallengeID,
		CSRDER:      base64.StdEncoding.EncodeToString(csrDER),
		Proof:       base64.StdEncoding.EncodeToString(proof),
	})
	if err != nil {
		t.Fatal(err)
	}
	completionRequest := httptest.NewRequest(http.MethodPost, completionPathFor(principal), bytes.NewReader(completionBody))
	completionRequest.Header.Set("Content-Type", "application/json")
	completionRequest = completionRequest.WithContext(WithPrincipal(completionRequest.Context(), principal))
	completionRecorder := httptest.NewRecorder()
	handler.ServeHTTP(completionRecorder, completionRequest)
	if completionRecorder.Code != http.StatusAccepted {
		t.Fatalf("completion status = %d, body=%s", completionRecorder.Code, completionRecorder.Body.String())
	}
	var completion completionResponse
	if err := json.Unmarshal(completionRecorder.Body.Bytes(), &completion); err != nil {
		t.Fatal(err)
	}
	if completion.IssuanceJobID == "" || !store.consumed {
		t.Fatalf("completion response or store state invalid: %+v consumed=%v", completion, store.consumed)
	}
	if challengeRecorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("challenge response must not be cached")
	}
}

func TestHandlerFailsClosedWhenRateLimiterIsUnavailable(t *testing.T) {
	handler, _, _, _ := testHandler(t, fixedLimiter{err: errors.New("database unavailable")})
	principal := testPrincipal()
	body, err := json.Marshal(challengeRequest{
		Platform: "linux",
		CSRDER:   base64.StdEncoding.EncodeToString([]byte("not-a-valid-csr")),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, challengePathFor(principal), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "limiter-unavailable")
	req = req.WithContext(WithPrincipal(req.Context(), principal))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("rate limiter outage status=%d, want 503", recorder.Code)
	}
}

func TestHandlerRequiresPrincipalAndRateLimit(t *testing.T) {
	handler, _, _, _ := testHandler(t, fixedLimiter{allow: true})
	req := httptest.NewRequest(http.MethodPost, challengePathFor(testPrincipal()), bytes.NewBufferString("{}"))
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", recorder.Code)
	}

	limited, _, _, _ := testHandler(t, fixedLimiter{allow: false})
	req = httptest.NewRequest(http.MethodPost, challengePathFor(testPrincipal()), bytes.NewBufferString("{}"))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(WithPrincipal(req.Context(), testPrincipal()))
	recorder = httptest.NewRecorder()
	limited.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited status = %d, want 429", recorder.Code)
	}
}

func TestHandlerValidatesMethodContentTypeAndJSON(t *testing.T) {
	handler, _, _, _ := testHandler(t, fixedLimiter{allow: true})
	newRequest := func(method, contentType, body string) *http.Request {
		req := httptest.NewRequest(method, challengePathFor(testPrincipal()), bytes.NewBufferString(body))
		req.Header.Set("Content-Type", contentType)
		return req.WithContext(WithPrincipal(req.Context(), testPrincipal()))
	}

	cases := []struct {
		name    string
		request *http.Request
		want    int
	}{
		{name: "method", request: newRequest(http.MethodGet, "application/json", "{}"), want: http.StatusMethodNotAllowed},
		{name: "content type", request: newRequest(http.MethodPost, "text/plain", "{}"), want: http.StatusUnsupportedMediaType},
		{name: "unknown field", request: newRequest(http.MethodPost, "application/json", `{"platform":"linux","csr_der":"AA==","unexpected":true}`), want: http.StatusBadRequest},
		{name: "invalid JSON", request: newRequest(http.MethodPost, "application/json", "{"), want: http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, tc.request)
			if recorder.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, tc.want, recorder.Body.String())
			}
		})
	}
}

func TestHandlerRejectsPrincipalForDifferentPathTenant(t *testing.T) {
	handler, _, _, _ := testHandler(t, fixedLimiter{allow: true})
	principal := testPrincipal()
	otherOrganization := "33333333-3333-4333-8333-333333333333"
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+otherOrganization+"/device-enrollment/challenges", bytes.NewBufferString("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "tenant-mismatch")
	req = req.WithContext(WithPrincipal(req.Context(), principal))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant principal status=%d, want 403", recorder.Code)
	}
}

func TestHandlerMapsIdempotencyConflict(t *testing.T) {
	handler, store, _, csrDER := testHandler(t, fixedLimiter{allow: true})
	store.idempotency["reused-key"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	store.challenges["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"] = service.Challenge{
		ID:      service.ID{1},
		CSRHash: sha256.Sum256([]byte("different")),
	}
	body, err := json.Marshal(challengeRequest{Platform: "linux", CSRDER: base64.StdEncoding.EncodeToString(csrDER)})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, challengePathFor(testPrincipal()), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "reused-key")
	req = req.WithContext(WithPrincipal(req.Context(), testPrincipal()))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("idempotency status = %d, want 409; body=%s", recorder.Code, recorder.Body.String())
	}
	var response errorResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Error != "idempotency_conflict" {
		t.Fatalf("error code = %q", response.Error)
	}
}

func TestNewHandlerRequiresRateLimiter(t *testing.T) {
	enrollment, err := service.New(newMemoryStore(), "https://control.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHandler(enrollment, nil); !errors.Is(err, ErrInvalidHandlerConfig) {
		t.Fatalf("nil limiter error = %v", err)
	}
}
