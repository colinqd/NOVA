package worker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

type memoryStore struct {
	job          Job
	found        bool
	retried      bool
	terminal     bool
	completed    bool
	retryCode    string
	terminalCode string
	retryDelay   time.Duration
	record       CertificateRecord
}

func (m *memoryStore) ClaimNext(_ context.Context, _ string, _ time.Duration) (Job, bool, error) {
	if !m.found {
		return Job{}, false, nil
	}
	m.found = false
	m.job.Attempts++
	m.job.SPKIDER = append([]byte(nil), m.job.SPKIDER...)
	return m.job, true, nil
}

func (m *memoryStore) MarkRetryable(_ context.Context, _ service.ID, _, code string, delay time.Duration) error {
	m.retried = true
	m.retryCode = code
	m.retryDelay = delay
	return nil
}

func (m *memoryStore) MarkTerminal(_ context.Context, _ service.ID, _, code string) error {
	m.terminal = true
	m.terminalCode = code
	return nil
}

func (m *memoryStore) CompleteIssuance(_ context.Context, _ service.ID, _ string, record CertificateRecord) error {
	m.completed = true
	m.record = record
	return nil
}

type testCA struct {
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	err    error
	badSAN bool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "NOVA test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{key: key, cert: cert}
}

func (ca *testCA) IssueDeviceCertificate(_ context.Context, request IssueRequest) (IssuedCertificate, error) {
	if ca.err != nil {
		return IssuedCertificate{}, ca.err
	}
	publicKey, err := x509.ParsePKIXPublicKey(request.SPKIDER)
	if err != nil {
		return IssuedCertificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return IssuedCertificate{}, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	uriText := deviceURI(request.OrganizationID, request.DeviceID)
	if ca.badSAN {
		uriText = "spiffe://device.nova/tenant/wrong/device/wrong"
	}
	uri, err := url.Parse(uriText)
	if err != nil {
		return IssuedCertificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "NOVA device"},
		NotBefore:             request.NotBefore,
		NotAfter:              request.NotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, publicKey, ca.key)
	if err != nil {
		return IssuedCertificate{}, err
	}
	return IssuedCertificate{
		DER:                  der,
		IssuerCertificateDER: ca.cert.Raw,
		IssuerID:             "ephemeral-test-ca",
		ProfileVersion:       DeviceCertificateProfileV1,
	}, nil
}

func newTestJob(t *testing.T) Job {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Job{
		ID:             newID(t),
		ChallengeID:    newID(t),
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		DeviceID:       "22222222-2222-4222-8222-222222222222",
		KeyID:          "33333333-3333-4333-8333-333333333333",
		SPKIDER:        spki,
	}
}

func newID(t *testing.T) service.ID {
	t.Helper()
	var id service.ID
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

func newWorker(t *testing.T, store *memoryStore, issuer Issuer) *Worker {
	t.Helper()
	w, err := New(store, issuer, Config{
		WorkerID:       "test-worker-1",
		LeaseDuration:  time.Minute,
		CertificateTTL: 24 * time.Hour,
		MaxAttempts:    3,
		RetryBase:      10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestRunOnceIssuesAndCompletesCertificate(t *testing.T) {
	job := newTestJob(t)
	store := &memoryStore{job: job, found: true}
	ca := newTestCA(t)
	w := newWorker(t, store, ca)

	processed, err := w.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !processed || !store.completed || store.retried || store.terminal {
		t.Fatalf("unexpected worker outcome: processed=%v completed=%v retry=%v terminal=%v", processed, store.completed, store.retried, store.terminal)
	}
	cert, err := x509.ParseCertificate(store.record.DER)
	if err != nil {
		t.Fatal(err)
	}
	if cert.SerialNumber.String() != store.record.SerialNumber ||
		store.record.IssuerID != "ephemeral-test-ca" ||
		store.record.ProfileVersion != DeviceCertificateProfileV1 {
		t.Fatal("certificate record metadata does not match the issued certificate")
	}
}

func TestRunOnceSchedulesTransientIssuerFailure(t *testing.T) {
	job := newTestJob(t)
	store := &memoryStore{job: job, found: true}
	ca := newTestCA(t)
	ca.err = errors.New("temporary signer outage")
	w := newWorker(t, store, ca)

	processed, err := w.RunOnce(context.Background())
	if !processed || err == nil {
		t.Fatalf("expected processed job and issuer error, got processed=%v err=%v", processed, err)
	}
	if !store.retried || store.retryCode != "issuer_unavailable" || store.retryDelay != 10*time.Second {
		t.Fatalf("unexpected retry schedule: retry=%v code=%s delay=%s", store.retried, store.retryCode, store.retryDelay)
	}
}

func TestRunOnceStopsAfterRetryLimit(t *testing.T) {
	job := newTestJob(t)
	job.Attempts = 2
	store := &memoryStore{job: job, found: true}
	ca := newTestCA(t)
	ca.err = errors.New("signer remains unavailable")
	w := newWorker(t, store, ca)

	processed, err := w.RunOnce(context.Background())
	if !processed || err == nil || !store.terminal || store.terminalCode != "issuer_retry_limit" {
		t.Fatalf("expected terminal failure at retry limit, got processed=%v err=%v terminal=%v code=%s", processed, err, store.terminal, store.terminalCode)
	}
}

func TestRunOnceRejectsIssuerProfileViolation(t *testing.T) {
	job := newTestJob(t)
	store := &memoryStore{job: job, found: true}
	ca := newTestCA(t)
	ca.badSAN = true
	w := newWorker(t, store, ca)

	processed, err := w.RunOnce(context.Background())
	if !processed || !errors.Is(err, ErrIssuerProfile) || !store.terminal || store.terminalCode != "issuer_profile_violation" {
		t.Fatalf("expected terminal profile violation, got processed=%v err=%v terminal=%v code=%s", processed, err, store.terminal, store.terminalCode)
	}
}

func TestRunOnceReturnsWhenQueueIsEmpty(t *testing.T) {
	store := &memoryStore{}
	w := newWorker(t, store, newTestCA(t))
	processed, err := w.RunOnce(context.Background())
	if err != nil || processed {
		t.Fatalf("empty queue should be a no-op, got processed=%v err=%v", processed, err)
	}
}
