package authn

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/httpapi"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

type fakeVerifier struct {
	identity VerifiedIdentity
	err      error
	token    string
}

func (f *fakeVerifier) VerifyAccessToken(_ context.Context, token string) (VerifiedIdentity, error) {
	f.token = token
	return f.identity, f.err
}

type fakeResolver struct {
	principal      service.Principal
	err            error
	issuer         string
	subject        string
	organizationID string
	calls          int
}

func (f *fakeResolver) ResolvePrincipal(_ context.Context, issuer, subject, organizationID string) (service.Principal, error) {
	f.calls++
	f.issuer = issuer
	f.subject = subject
	f.organizationID = organizationID
	return f.principal, f.err
}

func TestMiddlewareAttachesPrincipalFromVerifiedIdentity(t *testing.T) {
	orgID := "11111111-1111-4111-8111-111111111111"
	userID := "22222222-2222-4222-8222-222222222222"
	verifier := &fakeVerifier{identity: VerifiedIdentity{
		Issuer:  "https://idp.example.test/",
		Subject: "opaque-subject-123",
	}}
	resolver := &fakeResolver{principal: service.Principal{OrganizationID: orgID, UserID: userID}}
	middleware, err := NewMiddleware(verifier, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		principal, ok := httpapi.PrincipalFromContext(r.Context())
		if !ok || principal.OrganizationID != orgID || principal.UserID != userID {
			t.Fatalf("unexpected request principal: %+v ok=%v", principal, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+orgID+"/device-enrollment/challenges", nil)
	req.Header.Set("Authorization", "Bearer opaque-access-token")
	req.Header.Set("X-NOVA-Organization-ID", "33333333-3333-4333-8333-333333333333")
	recorder := httptest.NewRecorder()
	middleware.Wrap(next).ServeHTTP(recorder, req)

	if !called || recorder.Code != http.StatusNoContent {
		t.Fatalf("middleware did not pass request: called=%v status=%d", called, recorder.Code)
	}
	if verifier.token != "opaque-access-token" || resolver.issuer != "https://idp.example.test/" ||
		resolver.subject != "opaque-subject-123" || resolver.organizationID != orgID || resolver.calls != 1 {
		t.Fatalf("unexpected verified identity or tenant resolution: verifier=%+v resolver=%+v", verifier, resolver)
	}
}

func TestMiddlewareRejectsMissingOrInvalidBearerToken(t *testing.T) {
	orgID := "11111111-1111-4111-8111-111111111111"
	verifier := &fakeVerifier{err: errors.New("invalid signature")}
	resolver := &fakeResolver{}
	middleware, err := NewMiddleware(verifier, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{"", "Basic abc", "Bearer", "Bearer a b", "Bearer invalid"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+orgID+"/device-enrollment/challenges", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		recorder := httptest.NewRecorder()
		middleware.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("unauthenticated request reached next handler")
		})).ServeHTTP(recorder, req)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("authorization %q status=%d, want 401", header, recorder.Code)
		}
	}
	if resolver.calls != 0 {
		t.Fatalf("resolver called for invalid bearer tokens: %d", resolver.calls)
	}
}

func TestMiddlewareRejectsInactiveTenantMembership(t *testing.T) {
	orgID := "11111111-1111-4111-8111-111111111111"
	verifier := &fakeVerifier{identity: VerifiedIdentity{Issuer: "https://idp.example.test/", Subject: "sub-1"}}
	resolver := &fakeResolver{err: service.ErrEnrollmentRejected}
	middleware, err := NewMiddleware(verifier, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+orgID+"/device-enrollment/completions", nil)
	req.Header.Set("Authorization", "Bearer valid-token")
	recorder := httptest.NewRecorder()
	middleware.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("unauthorized tenant request reached next handler")
	})).ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("tenant denial status=%d, want 403", recorder.Code)
	}
}

func TestMiddlewareReturnsServiceUnavailableForVerifierOrResolverOutage(t *testing.T) {
	orgID := "11111111-1111-4111-8111-111111111111"
	verifier := &fakeVerifier{err: ErrTokenVerifierUnavailable}
	resolver := &fakeResolver{}
	middleware, err := NewMiddleware(verifier, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/organizations/"+orgID+"/device-enrollment/challenges", nil)
	request.Header.Set("Authorization", "Bearer valid-token")
	recorder := httptest.NewRecorder()
	middleware.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("verifier outage request reached next handler")
	})).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("verifier outage status=%d, want 503", recorder.Code)
	}

	verifier.err = nil
	verifier.identity = VerifiedIdentity{Issuer: "https://idp.example.test/", Subject: "sub-1"}
	resolver.err = errors.New("database unavailable")
	middleware, err = NewMiddleware(verifier, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/v1/organizations/"+orgID+"/device-enrollment/challenges", nil)
	request.Header.Set("Authorization", "Bearer valid-token")
	recorder = httptest.NewRecorder()
	middleware.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("resolver outage request reached next handler")
	})).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("resolver outage status=%d, want 503", recorder.Code)
	}
}

func TestMiddlewareRejectsInvalidTenantPath(t *testing.T) {
	verifier := &fakeVerifier{identity: VerifiedIdentity{Issuer: "https://idp.example.test/", Subject: "sub-1"}}
	resolver := &fakeResolver{}
	middleware, err := NewMiddleware(verifier, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/device-enrollment/challenges", nil)
	req.Header.Set("Authorization", "Bearer valid-token")
	recorder := httptest.NewRecorder()
	middleware.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("invalid route reached next handler")
	})).ServeHTTP(recorder, req)
	if recorder.Code != http.StatusNotFound || resolver.calls != 0 {
		t.Fatalf("invalid tenant path result: status=%d resolver_calls=%d", recorder.Code, resolver.calls)
	}
}
