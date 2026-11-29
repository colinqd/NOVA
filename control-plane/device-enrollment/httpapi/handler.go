// Package httpapi exposes the device enrollment service over net/http.
// Authentication and tenant membership are supplied by the host control plane.
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

const (
	challengeOperation  = "challenges"
	completionOperation = "completions"
	maxRequestBytes     = 24 * 1024
	maxProofBytes       = 128
)

var ErrInvalidHandlerConfig = errors.New("invalid enrollment HTTP handler configuration")

type contextKey struct{}

type RateLimiter interface {
	Allow(ctx context.Context, principal service.Principal, operation string) (bool, error)
}

type Handler struct {
	enrollment *service.Service
	limiter    RateLimiter
}

type challengeRequest struct {
	Platform string `json:"platform"`
	CSRDER   string `json:"csr_der"`
}

type completionRequest struct {
	ChallengeID string `json:"challenge_id"`
	CSRDER      string `json:"csr_der"`
	Proof       string `json:"proof"`
}

type challengeResponse struct {
	ChallengeID     string `json:"challenge_id"`
	DeviceID        string `json:"device_id"`
	KeyID           string `json:"key_id"`
	ExpiresAtUnixMS uint64 `json:"expires_at_unix_ms"`
	Transcript      string `json:"transcript"`
}

type completionResponse struct {
	IssuanceJobID string `json:"issuance_job_id"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func NewHandler(enrollment *service.Service, limiter RateLimiter) (*Handler, error) {
	if enrollment == nil || limiter == nil {
		return nil, ErrInvalidHandlerConfig
	}
	return &Handler{enrollment: enrollment, limiter: limiter}, nil
}

// WithPrincipal is intended for trusted authentication middleware after OIDC
// token validation and active tenant-membership authorization. Never populate
// this context value from client-controlled headers or request JSON.
func WithPrincipal(ctx context.Context, principal service.Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, principal)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	organizationID, operation, ok := enrollmentRoute(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	switch operation {
	case challengeOperation:
		h.createChallenge(w, r, organizationID)
	case completionOperation:
		h.completeEnrollment(w, r, organizationID)
	default:
		writeError(w, http.StatusNotFound, "not_found")
	}
}

func (h *Handler) createChallenge(w http.ResponseWriter, r *http.Request, organizationID string) {
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if principal.OrganizationID != organizationID {
		writeError(w, http.StatusForbidden, "tenant_access_denied")
		return
	}
	allowed, err := h.limiter.Allow(r.Context(), principal, "device_enrollment_challenge")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "rate_limiter_unavailable")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if !isJSON(r.Header.Get("Content-Type")) {
		writeError(w, http.StatusUnsupportedMediaType, "content_type_must_be_application_json")
		return
	}

	var request challengeRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if len(idempotencyKey) == 0 || len(idempotencyKey) > 128 {
		writeError(w, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	csrDER, err := base64.StdEncoding.DecodeString(request.CSRDER)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_csr_encoding")
		return
	}
	result, err := h.enrollment.CreateChallenge(r.Context(), principal, request.Platform, csrDER, idempotencyKey)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, challengeResponse{
		ChallengeID:     result.ChallengeID,
		DeviceID:        result.DeviceID,
		KeyID:           result.KeyID,
		ExpiresAtUnixMS: result.ExpiresAtUnixMS,
		Transcript:      base64.StdEncoding.EncodeToString(result.Transcript),
	})
}

func (h *Handler) completeEnrollment(w http.ResponseWriter, r *http.Request, organizationID string) {
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if principal.OrganizationID != organizationID {
		writeError(w, http.StatusForbidden, "tenant_access_denied")
		return
	}
	allowed, err := h.limiter.Allow(r.Context(), principal, "device_enrollment_complete")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "rate_limiter_unavailable")
		return
	}
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if !isJSON(r.Header.Get("Content-Type")) {
		writeError(w, http.StatusUnsupportedMediaType, "content_type_must_be_application_json")
		return
	}

	var request completionRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeDecodeError(w, err)
		return
	}
	csrDER, err := base64.StdEncoding.DecodeString(request.CSRDER)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_csr_encoding")
		return
	}
	proof, err := base64.StdEncoding.DecodeString(request.Proof)
	if err != nil || len(proof) == 0 || len(proof) > maxProofBytes {
		writeError(w, http.StatusBadRequest, "invalid_proof_encoding")
		return
	}
	jobID, err := h.enrollment.CompleteEnrollment(r.Context(), principal, request.ChallengeID, csrDER, proof)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, completionResponse{IssuanceJobID: jobID})
}

func enrollmentRoute(path string) (string, string, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) != 5 || parts[0] != "v1" || parts[1] != "organizations" ||
		parts[3] != "device-enrollment" ||
		(parts[4] != challengeOperation && parts[4] != completionOperation) {
		return "", "", false
	}
	if _, err := service.ParseID(parts[2]); err != nil {
		return "", "", false
	}
	return parts[2], parts[4], true
}

func PrincipalFromContext(ctx context.Context) (service.Principal, bool) {
	return principalFromContext(ctx)
}

func principalFromContext(ctx context.Context) (service.Principal, bool) {
	principal, ok := ctx.Value(contextKey{}).(service.Principal)
	if !ok || principal.OrganizationID == "" || principal.UserID == "" {
		return service.Principal{}, false
	}
	return principal, true
}

func isJSON(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "application/json"
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid_json_request")
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrInvalidRequest):
		writeError(w, http.StatusBadRequest, "invalid_enrollment_request")
	case errors.Is(err, service.ErrIdempotencyConflict):
		writeError(w, http.StatusConflict, "idempotency_conflict")
	case errors.Is(err, service.ErrEnrollmentRejected):
		writeError(w, http.StatusForbidden, "enrollment_rejected")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorResponse{Error: code})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
