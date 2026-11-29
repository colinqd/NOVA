// Package authn provides provider-neutral bearer-token authentication and
// tenant-scoped principal resolution for the enrollment HTTP API.
package authn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/httpapi"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

const maxBearerTokenLength = 8192

var (
	ErrInvalidMiddlewareConfig  = errors.New("invalid enrollment authentication middleware configuration")
	ErrTokenVerifierUnavailable = errors.New("access token verifier temporarily unavailable")
)

type VerifiedIdentity struct {
	Issuer  string
	Subject string
}

// AccessTokenVerifier must validate the access token's cryptographic signature
// or introspection result, exact issuer, configured audience/resource, expiry,
// not-before, token type and allowed algorithms before returning claims. It
// must support key rotation and must never accept alg=none. Return ErrTokenVerifierUnavailable for transient discovery/JWKS/introspection outages. This interface
// deliberately leaves provider-specific JWT/introspection details to the
// selected OIDC provider adapter.
type AccessTokenVerifier interface {
	VerifyAccessToken(ctx context.Context, token string) (VerifiedIdentity, error)
}

type PrincipalResolver interface {
	ResolvePrincipal(ctx context.Context, issuer, subject, organizationID string) (service.Principal, error)
}

type TenantSelector func(*http.Request) (string, error)

type Middleware struct {
	verifier AccessTokenVerifier
	resolver PrincipalResolver
	tenant   TenantSelector
}

func NewMiddleware(verifier AccessTokenVerifier, resolver PrincipalResolver, tenant TenantSelector) (*Middleware, error) {
	if verifier == nil || resolver == nil {
		return nil, ErrInvalidMiddlewareConfig
	}
	if tenant == nil {
		tenant = PathOrganizationSelector
	}
	return &Middleware{verifier: verifier, resolver: resolver, tenant: tenant}, nil
}

// PathOrganizationSelector extracts the organization selector from
// /v1/organizations/{organization_id}/device-enrollment/{operation}.
// The path value is untrusted input; the resolver must confirm active
// membership for the verified issuer+subject on every request.
func PathOrganizationSelector(r *http.Request) (string, error) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[0] != "v1" || parts[1] != "organizations" ||
		parts[3] != "device-enrollment" ||
		(parts[4] != "challenges" && parts[4] != "completions") {
		return "", errors.New("invalid tenant-scoped enrollment path")
	}
	if _, err := service.ParseID(parts[2]); err != nil {
		return "", err
	}
	return parts[2], nil
}

func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		organizationID, err := m.tenant(r)
		if err != nil {
			writeAuthError(w, http.StatusNotFound, "not_found")
			return
		}
		if _, err := service.ParseID(organizationID); err != nil {
			writeAuthError(w, http.StatusNotFound, "not_found")
			return
		}

		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") ||
			len(parts[1]) == 0 || len(parts[1]) > maxBearerTokenLength {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeAuthError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		identity, err := m.verifier.VerifyAccessToken(r.Context(), parts[1])
		if errors.Is(err, ErrTokenVerifierUnavailable) {
			writeAuthError(w, http.StatusServiceUnavailable, "authentication_unavailable")
			return
		}
		if err != nil || len(identity.Issuer) == 0 || len(identity.Issuer) > 512 ||
			len(identity.Subject) == 0 || len(identity.Subject) > 255 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeAuthError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		principal, err := m.resolver.ResolvePrincipal(r.Context(), identity.Issuer, identity.Subject, organizationID)
		if errors.Is(err, service.ErrEnrollmentRejected) {
			writeAuthError(w, http.StatusForbidden, "tenant_access_denied")
			return
		}
		if err != nil {
			writeAuthError(w, http.StatusServiceUnavailable, "authentication_unavailable")
			return
		}
		if principal.OrganizationID != organizationID || principal.UserID == "" {
			writeAuthError(w, http.StatusForbidden, "tenant_access_denied")
			return
		}
		next.ServeHTTP(w, r.WithContext(httpapi.WithPrincipal(r.Context(), principal)))
	})
}

func writeAuthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: code})
}
