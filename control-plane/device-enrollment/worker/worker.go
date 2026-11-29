// Package worker implements asynchronous, lease-based device certificate issuance.
package worker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

const (
	DefaultLeaseDuration       = 2 * time.Minute
	DefaultRetryBase           = 10 * time.Second
	MaxLeaseDuration           = 10 * time.Minute
	MaxCertificateTTL          = 7 * 24 * time.Hour
	MaxCertificateDER          = 32 * 1024
	DeviceCertificateProfileV1 = "nova-device-client-v1"
)

var (
	ErrInvalidWorkerConfig = errors.New("invalid certificate worker configuration")
	ErrInvalidJob          = errors.New("invalid certificate issuance job")
	ErrIssuerProfile       = errors.New("issuer returned a certificate outside the NOVA device profile")
	ErrLeaseLost           = errors.New("certificate issuance job lease lost")
)

type Job struct {
	ID             service.ID
	ChallengeID    service.ID
	OrganizationID string
	DeviceID       string
	KeyID          string
	SPKIDER        []byte
	Attempts       int
}

type IssueRequest struct {
	OrganizationID string
	DeviceID       string
	KeyID          string
	SPKIDER        []byte
	NotBefore      time.Time
	NotAfter       time.Time
}

// IssuedCertificate carries the leaf and its direct issuer certificate.
// The worker validates the leaf signature and the NOVA device profile before
// asking the Store to activate the device.
type IssuedCertificate struct {
	DER                  []byte
	IssuerCertificateDER []byte
	IssuerID             string
	ProfileVersion       string
}

type Issuer interface {
	IssueDeviceCertificate(ctx context.Context, request IssueRequest) (IssuedCertificate, error)
}

type CertificateRecord struct {
	DER            []byte
	IssuerID       string
	SerialNumber   string
	ProfileVersion string
	NotBefore      time.Time
	NotAfter       time.Time
}

type Store interface {
	ClaimNext(ctx context.Context, workerID string, lease time.Duration) (Job, bool, error)
	MarkRetryable(ctx context.Context, jobID service.ID, workerID, errorCode string, delay time.Duration) error
	MarkTerminal(ctx context.Context, jobID service.ID, workerID, errorCode string) error
	CompleteIssuance(ctx context.Context, jobID service.ID, workerID string, certificate CertificateRecord) error
}

type Config struct {
	WorkerID       string
	LeaseDuration  time.Duration
	CertificateTTL time.Duration
	MaxAttempts    int
	RetryBase      time.Duration
}

type Worker struct {
	store          Store
	issuer         Issuer
	workerID       string
	leaseDuration  time.Duration
	certificateTTL time.Duration
	maxAttempts    int
	retryBase      time.Duration
	now            func() time.Time
}

func New(store Store, issuer Issuer, config Config) (*Worker, error) {
	if store == nil || issuer == nil || len(config.WorkerID) == 0 || len(config.WorkerID) > 128 {
		return nil, ErrInvalidWorkerConfig
	}
	if config.LeaseDuration <= 0 {
		config.LeaseDuration = DefaultLeaseDuration
	}
	if config.LeaseDuration > MaxLeaseDuration || config.CertificateTTL <= 0 || config.CertificateTTL > MaxCertificateTTL {
		return nil, ErrInvalidWorkerConfig
	}
	if config.MaxAttempts <= 0 {
		config.MaxAttempts = 5
	}
	if config.RetryBase <= 0 {
		config.RetryBase = DefaultRetryBase
	}
	return &Worker{
		store: store, issuer: issuer, workerID: config.WorkerID,
		leaseDuration: config.LeaseDuration, certificateTTL: config.CertificateTTL,
		maxAttempts: config.MaxAttempts, retryBase: config.RetryBase, now: time.Now,
	}, nil
}

// RunOnce claims at most one outbox job. Transient issuer errors are scheduled
// for retry; malformed issuer output is terminal. It never performs CA signing
// inside a database transaction.
func (w *Worker) RunOnce(ctx context.Context) (bool, error) {
	job, found, err := w.store.ClaimNext(ctx, w.workerID, w.leaseDuration)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	if err := validateJob(job); err != nil {
		if markErr := w.store.MarkTerminal(ctx, job.ID, w.workerID, "invalid_issuance_context"); markErr != nil {
			return true, fmt.Errorf("%w; mark terminal: %v", err, markErr)
		}
		return true, err
	}

	now := w.now().UTC().Truncate(time.Second)
	request := IssueRequest{
		OrganizationID: job.OrganizationID,
		DeviceID:       job.DeviceID,
		KeyID:          job.KeyID,
		SPKIDER:        append([]byte(nil), job.SPKIDER...),
		NotBefore:      now.Add(-30 * time.Second),
		NotAfter:       now.Add(w.certificateTTL),
	}
	issued, err := w.issuer.IssueDeviceCertificate(ctx, request)
	if err != nil {
		if job.Attempts >= w.maxAttempts {
			if markErr := w.store.MarkTerminal(ctx, job.ID, w.workerID, "issuer_retry_limit"); markErr != nil {
				return true, fmt.Errorf("issuer failed: %v; mark terminal: %w", err, markErr)
			}
		} else if markErr := w.store.MarkRetryable(ctx, job.ID, w.workerID, "issuer_unavailable", w.retryDelay(job.Attempts)); markErr != nil {
			return true, fmt.Errorf("issuer failed: %v; schedule retry: %w", err, markErr)
		}
		return true, fmt.Errorf("certificate issuer failed: %w", err)
	}

	record, err := validateIssuedCertificate(job, request, issued)
	if err != nil {
		if markErr := w.store.MarkTerminal(ctx, job.ID, w.workerID, "issuer_profile_violation"); markErr != nil {
			return true, fmt.Errorf("%w; mark terminal: %v", err, markErr)
		}
		return true, err
	}
	if err := w.store.CompleteIssuance(ctx, job.ID, w.workerID, record); err != nil {
		return true, err
	}
	return true, nil
}

func (w *Worker) retryDelay(attempt int) time.Duration {
	delay := w.retryBase
	for i := 1; i < attempt && delay < 15*time.Minute; i++ {
		delay *= 2
	}
	if delay > 15*time.Minute {
		return 15 * time.Minute
	}
	return delay
}

func validateJob(job Job) error {
	if job.ID == (service.ID{}) || job.ChallengeID == (service.ID{}) || job.Attempts < 1 {
		return ErrInvalidJob
	}
	if _, err := service.ParseID(job.OrganizationID); err != nil {
		return ErrInvalidJob
	}
	if _, err := service.ParseID(job.DeviceID); err != nil {
		return ErrInvalidJob
	}
	if _, err := service.ParseID(job.KeyID); err != nil {
		return ErrInvalidJob
	}
	publicKey, err := x509.ParsePKIXPublicKey(job.SPKIDER)
	if err != nil {
		return ErrInvalidJob
	}
	ecdsaKey, ok := publicKey.(*ecdsa.PublicKey)
	if !ok || ecdsaKey.Curve != elliptic.P256() {
		return ErrInvalidJob
	}
	return nil
}

func validateIssuedCertificate(job Job, request IssueRequest, issued IssuedCertificate) (CertificateRecord, error) {
	if len(issued.DER) == 0 || len(issued.DER) > MaxCertificateDER ||
		len(issued.IssuerCertificateDER) == 0 || len(issued.IssuerCertificateDER) > MaxCertificateDER ||
		len(issued.IssuerID) == 0 || len(issued.IssuerID) > 128 ||
		issued.ProfileVersion != DeviceCertificateProfileV1 {
		return CertificateRecord{}, ErrIssuerProfile
	}
	leaf, err := x509.ParseCertificate(issued.DER)
	if err != nil {
		return CertificateRecord{}, fmt.Errorf("%w: malformed leaf certificate", ErrIssuerProfile)
	}
	issuer, err := x509.ParseCertificate(issued.IssuerCertificateDER)
	if err != nil || !issuer.IsCA || !issuer.BasicConstraintsValid {
		return CertificateRecord{}, fmt.Errorf("%w: malformed issuer certificate", ErrIssuerProfile)
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		return CertificateRecord{}, fmt.Errorf("%w: leaf signature does not match issuer", ErrIssuerProfile)
	}
	expectedURI := deviceURI(job.OrganizationID, job.DeviceID)
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != expectedURI ||
		len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 {
		return CertificateRecord{}, fmt.Errorf("%w: URI SAN mismatch or unexpected SAN", ErrIssuerProfile)
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, job.SPKIDER) ||
		leaf.IsCA || !leaf.BasicConstraintsValid ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		leaf.Subject.CommonName != "NOVA device" ||
		!leaf.NotBefore.Equal(request.NotBefore) || !leaf.NotAfter.Equal(request.NotAfter) ||
		leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 159 {
		return CertificateRecord{}, fmt.Errorf("%w: leaf certificate constraints mismatch", ErrIssuerProfile)
	}
	if leaf.Issuer.String() != issuer.Subject.String() {
		return CertificateRecord{}, fmt.Errorf("%w: issuer name mismatch", ErrIssuerProfile)
	}
	if request.NotAfter.Sub(request.NotBefore) <= 0 {
		return CertificateRecord{}, ErrIssuerProfile
	}
	return CertificateRecord{
		DER:            append([]byte(nil), issued.DER...),
		IssuerID:       issued.IssuerID,
		SerialNumber:   leaf.SerialNumber.String(),
		ProfileVersion: issued.ProfileVersion,
		NotBefore:      leaf.NotBefore.UTC(),
		NotAfter:       leaf.NotAfter.UTC(),
	}, nil
}

func deviceURI(organizationID, deviceID string) string {
	return (&url.URL{
		Scheme: "spiffe",
		Host:   "device.nova",
		Path:   fmt.Sprintf("/tenant/%s/device/%s", organizationID, deviceID),
	}).String()
}
