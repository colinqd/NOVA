package worker_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/store"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/worker"
)

type ephemeralIntegrationCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newEphemeralIntegrationCA(t *testing.T) *ephemeralIntegrationCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "NOVA integration test CA"},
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
	return &ephemeralIntegrationCA{key: key, cert: cert}
}

func (ca *ephemeralIntegrationCA) IssueDeviceCertificate(_ context.Context, request worker.IssueRequest) (worker.IssuedCertificate, error) {
	publicKey, err := x509.ParsePKIXPublicKey(request.SPKIDER)
	if err != nil {
		return worker.IssuedCertificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return worker.IssuedCertificate{}, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	uri, err := url.Parse("spiffe://device.nova/tenant/" + request.OrganizationID + "/device/" + request.DeviceID)
	if err != nil {
		return worker.IssuedCertificate{}, err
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
		return worker.IssuedCertificate{}, err
	}
	return worker.IssuedCertificate{
		DER:                  der,
		IssuerCertificateDER: ca.cert.Raw,
		IssuerID:             "ephemeral-postgres-test-ca",
		ProfileVersion:       worker.DeviceCertificateProfileV1,
	}, nil
}

func TestPostgresEnrollmentToCertificateActivation(t *testing.T) {
	if os.Getenv("NOVA_TEST_CA_WORKER") != "1" {
		t.Skip("set NOVA_TEST_CA_WORKER=1 after applying migration 0003")
	}
	dsn := os.Getenv("NOVA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NOVA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	principal := createWorkerTestPrincipal(t, ctx, pool)

	apiConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	apiConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_api")
		return err
	}
	apiPool, err := pgxpool.NewWithConfig(ctx, apiConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer apiPool.Close()
	apiPersistence, err := store.NewPostgresStore(apiPool)
	if err != nil {
		t.Fatal(err)
	}

	workerConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	workerConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_ca_worker")
		return err
	}
	workerPool, err := pgxpool.NewWithConfig(ctx, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer workerPool.Close()
	workerPersistence, err := store.NewPostgresStore(workerPool)
	if err != nil {
		t.Fatal(err)
	}

	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "untrusted-client-requested-name"},
		DNSNames: []string{"untrusted.example.invalid"},
	}, deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := service.New(apiPersistence, "https://control.example.test", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := enrollment.CreateChallenge(ctx, principal, "linux", csrDER, "full-flow-integration-001")
	if err != nil {
		t.Fatalf("create challenge: %v", err)
	}
	digest := sha256.Sum256(challenge.Transcript)
	proof, err := ecdsa.SignASN1(rand.Reader, deviceKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	jobID, err := enrollment.CompleteEnrollment(ctx, principal, challenge.ChallengeID, csrDER, proof)
	if err != nil {
		t.Fatalf("complete proof of possession: %v", err)
	}

	issuer := newEphemeralIntegrationCA(t)
	certificateWorker, err := worker.New(workerPersistence, issuer, worker.Config{
		WorkerID:       "integration-worker-1",
		LeaseDuration:  time.Minute,
		CertificateTTL: 24 * time.Hour,
		MaxAttempts:    3,
		RetryBase:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	processed, err := certificateWorker.RunOnce(ctx)
	if err != nil {
		t.Fatalf("run certificate worker: %v", err)
	}
	if !processed {
		t.Fatal("worker did not claim the pending issuance job")
	}

	var jobStatus, deviceStatus, keyStatus string
	if err := pool.QueryRow(ctx, `
SELECT j.status, d.status, k.status
FROM device_certificate_issuance_jobs AS j
JOIN device_enrollment_challenges AS c ON c.challenge_id = j.challenge_id
JOIN devices AS d ON d.id = c.device_id
JOIN device_keys AS k ON k.id = c.key_id
WHERE j.id::text = $1
`, jobID).Scan(&jobStatus, &deviceStatus, &keyStatus); err != nil {
		t.Fatal(err)
	}
	if jobStatus != "issued" || deviceStatus != "active" || keyStatus != "active" {
		t.Fatalf("unexpected final state: job=%s device=%s key=%s", jobStatus, deviceStatus, keyStatus)
	}

	var certDER []byte
	var serial, certChallengeID string
	if err := pool.QueryRow(ctx, `
SELECT certificate_der, serial_number::text, challenge_id::text
FROM device_certificates
WHERE challenge_id::text = $1
`, challenge.ChallengeID).Scan(&certDER, &serial, &certChallengeID); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	if cert.SerialNumber.String() != serial || certChallengeID != challenge.ChallengeID ||
		cert.Subject.CommonName != "NOVA device" ||
		len(cert.DNSNames) != 0 || len(cert.URIs) != 1 ||
		cert.URIs[0].String() != "spiffe://device.nova/tenant/"+principal.OrganizationID+"/device/"+challenge.DeviceID {
		t.Fatal("persisted certificate does not match the server-generated device identity profile")
	}

	var eventCount int
	if err := pool.QueryRow(ctx, `
SELECT count(*) FROM device_state_events
WHERE request_id = $1 AND action = 'certificate_issued'
`, jobID).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 1 {
		t.Fatalf("certificate_issued event count = %d, want 1", eventCount)
	}
	// Exercise lease recovery and retry state transitions using a second
	// pending job. A crashed worker's expired lease must be reclaimable.
	retryKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	retryCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ignored"},
	}, retryKey)
	if err != nil {
		t.Fatal(err)
	}
	retryChallenge, err := enrollment.CreateChallenge(ctx, principal, "linux", retryCSR, "lease-recovery-integration-002")
	if err != nil {
		t.Fatal(err)
	}
	retryDigest := sha256.Sum256(retryChallenge.Transcript)
	retryProof, err := ecdsa.SignASN1(rand.Reader, retryKey, retryDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enrollment.CompleteEnrollment(ctx, principal, retryChallenge.ChallengeID, retryCSR, retryProof); err != nil {
		t.Fatal(err)
	}
	firstClaim, found, err := workerPersistence.ClaimNext(ctx, "crashed-worker", time.Millisecond)
	if err != nil || !found {
		t.Fatalf("first lease claim: found=%v err=%v", found, err)
	}
	time.Sleep(5 * time.Millisecond)
	reclaimed, found, err := workerPersistence.ClaimNext(ctx, "recovery-worker", time.Minute)
	if err != nil || !found || reclaimed.ID != firstClaim.ID || reclaimed.Attempts != firstClaim.Attempts+1 {
		t.Fatalf("expired lease reclaim: found=%v attempts=%d err=%v", found, reclaimed.Attempts, err)
	}
	if err := workerPersistence.MarkRetryable(ctx, reclaimed.ID, "recovery-worker", "test_retry", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	retried, found, err := workerPersistence.ClaimNext(ctx, "terminal-worker", time.Minute)
	if err != nil || !found || retried.ID != firstClaim.ID || retried.Attempts != reclaimed.Attempts+1 {
		t.Fatalf("retryable job claim: found=%v attempts=%d err=%v", found, retried.Attempts, err)
	}
	if err := workerPersistence.MarkTerminal(ctx, retried.ID, "terminal-worker", "test_terminal"); err != nil {
		t.Fatal(err)
	}
	var terminalStatus string
	var leaseOwner string
	if err := pool.QueryRow(ctx, "SELECT status, COALESCE(lease_owner, '') FROM device_certificate_issuance_jobs WHERE id::text = $1", retried.ID.String()).Scan(&terminalStatus, &leaseOwner); err != nil {
		t.Fatal(err)
	}
	if terminalStatus != "terminal_failed" || leaseOwner != "" {
		t.Fatalf("terminal job lease state invalid: status=%s lease_owner=%v", terminalStatus, leaseOwner)
	}

}

func createWorkerTestPrincipal(t *testing.T, ctx context.Context, pool *pgxpool.Pool) service.Principal {
	t.Helper()
	var organizationID, userID string
	suffix := time.Now().UTC().Format("20060102150405.000000000")
	if err := pool.QueryRow(ctx, `
INSERT INTO organizations (name, kind, status)
VALUES ($1, 'personal', 'active')
RETURNING id::text
`, "worker-integration-"+suffix).Scan(&organizationID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO users (email, status)
VALUES ($1, 'active')
RETURNING id::text
`, "worker-"+suffix+"@example.test").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO memberships (organization_id, user_id, role, status)
VALUES ($1, $2, 'owner', 'active')
`, organizationID, userID); err != nil {
		t.Fatal(err)
	}
	return service.Principal{OrganizationID: organizationID, UserID: userID}
}
