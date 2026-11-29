package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/worker"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/worker"
)

var _ worker.Store = (*PostgresStore)(nil)

func (s *PostgresStore) ClaimNext(ctx context.Context, workerID string, lease time.Duration) (worker.Job, bool, error) {
	if len(workerID) == 0 || len(workerID) > 128 || lease.Milliseconds() < 1 || lease > worker.MaxLeaseDuration {
		return worker.Job{}, false, errors.New("invalid worker lease request")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return worker.Job{}, false, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var jobIDText, challengeIDText string
	var attempts int
	err = tx.QueryRow(ctx, \`
WITH candidate AS (
  SELECT id
  FROM device_certificate_issuance_jobs
  WHERE (
    (status IN ('pending', 'retryable_failed') AND next_attempt_at <= clock_timestamp())
    OR (status = 'processing' AND lease_expires_at <= clock_timestamp())
  )
  ORDER BY next_attempt_at, created_at
  LIMIT 1
  FOR UPDATE SKIP LOCKED
)
UPDATE device_certificate_issuance_jobs AS j
SET status = 'processing',
    attempts = j.attempts + 1,
    lease_owner = $1,
    lease_expires_at = clock_timestamp() + ($2::double precision * interval '1 millisecond'),
    claimed_at = clock_timestamp(),
    updated_at = clock_timestamp()
FROM candidate
WHERE j.id = candidate.id
RETURNING j.id::text, j.challenge_id::text, j.attempts
\`, workerID, lease.Milliseconds()).Scan(&jobIDText, &challengeIDText, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return worker.Job{}, false, nil
	}
	if err != nil {
		return worker.Job{}, false, fmt.Errorf("claim issuance job: %w", err)
	}

	jobID, err := service.ParseID(jobIDText)
	if err != nil {
		return worker.Job{}, false, errCorruptChallenge
	}
	challengeID, err := service.ParseID(challengeIDText)
	if err != nil {
		return worker.Job{}, false, errCorruptChallenge
	}
	challengeUUID := uuidFromID(challengeID)

	var organizationID, deviceID, keyID string
	var spkiDER []byte
	err = tx.QueryRow(ctx, \`
SELECT c.organization_id::text, c.device_id::text, c.key_id::text, k.spki_der
FROM device_enrollment_challenges AS c
JOIN devices AS d
  ON d.id = c.device_id AND d.organization_id = c.organization_id
JOIN device_keys AS k
  ON k.id = c.key_id AND k.device_id = c.device_id AND k.organization_id = c.organization_id
WHERE c.challenge_id = $1
  AND c.consumed_at IS NOT NULL
  AND d.status = 'pending'
  AND k.status = 'pending'
\`, challengeUUID).Scan(&organizationID, &deviceID, &keyID, &spkiDER)
	if err != nil {
		return worker.Job{}, false, fmt.Errorf("load claimed issuance context: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return worker.Job{}, false, err
	}
	return worker.Job{
		ID: jobID,
		ChallengeID: challengeID,
		OrganizationID: organizationID,
		DeviceID: deviceID,
		KeyID: keyID,
		SPKIDER: append([]byte(nil), spkiDER...),
		Attempts: attempts,
	}, true, nil
}

func (s *PostgresStore) MarkRetryable(ctx context.Context, jobID service.ID, workerID, errorCode string, delay time.Duration) error {
	if jobID == (service.ID{}) || len(workerID) == 0 || len(workerID) > 128 ||
		len(errorCode) == 0 || len(errorCode) > 128 || delay.Milliseconds() < 1 || delay > 24*time.Hour {
		return errors.New("invalid retry update")
	}
	tag, err := s.pool.Exec(ctx, \`
UPDATE device_certificate_issuance_jobs
SET status = 'retryable_failed',
    next_attempt_at = clock_timestamp() + ($4::double precision * interval '1 millisecond'),
    last_error_code = $3,
    lease_owner = NULL,
    lease_expires_at = NULL,
    claimed_at = NULL,
    updated_at = clock_timestamp()
WHERE id = $1 AND status = 'processing' AND lease_owner = $2
\`, uuidFromID(jobID), workerID, errorCode, delay.Milliseconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return worker.ErrLeaseLost
	}
	return nil
}

func (s *PostgresStore) MarkTerminal(ctx context.Context, jobID service.ID, workerID, errorCode string) error {
	if jobID == (service.ID{}) || len(workerID) == 0 || len(workerID) > 128 ||
		len(errorCode) == 0 || len(errorCode) > 128 {
		return errors.New("invalid terminal update")
	}
	tag, err := s.pool.Exec(ctx, \`
UPDATE device_certificate_issuance_jobs
SET status = 'terminal_failed',
    last_error_code = $3,
    lease_owner = NULL,
    lease_expires_at = NULL,
    claimed_at = NULL,
    updated_at = clock_timestamp()
WHERE id = $1 AND status = 'processing' AND lease_owner = $2
\`, uuidFromID(jobID), workerID, errorCode)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return worker.ErrLeaseLost
	}
	return nil
}

func (s *PostgresStore) CompleteIssuance(ctx context.Context, jobID service.ID, workerID string, record worker.CertificateRecord) error {
	if jobID == (service.ID{}) || len(workerID) == 0 || len(workerID) > 128 ||
		len(record.DER) == 0 || len(record.DER) > worker.MaxCertificateDER ||
		len(record.IssuerID) == 0 || len(record.IssuerID) > 128 ||
		record.ProfileVersion != worker.DeviceCertificateProfileV1 ||
		record.NotAfter.IsZero() || !record.NotAfter.After(record.NotBefore) {
		return errors.New("invalid certificate completion record")
	}
	cert, err := x509.ParseCertificate(record.DER)
	if err != nil || cert.SerialNumber == nil ||
		cert.SerialNumber.String() != record.SerialNumber || cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 159 ||
		!cert.NotBefore.Equal(record.NotBefore) || !cert.NotAfter.Equal(record.NotAfter) {
		return errors.New("certificate completion record does not match DER")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var challengeIDText, status, leaseOwner string
	var leaseValid, hasCertificate bool
	err = tx.QueryRow(ctx, \`
SELECT challenge_id::text, status, COALESCE(lease_owner, ''),
       COALESCE(lease_expires_at > clock_timestamp(), false),
       certificate_id IS NOT NULL
FROM device_certificate_issuance_jobs
WHERE id = $1
FOR UPDATE
\`, uuidFromID(jobID)).Scan(&challengeIDText, &status, &leaseOwner, &leaseValid, &hasCertificate)
	if err != nil {
		return err
	}
	if status == "issued" && hasCertificate {
		return nil
	}
	if status != "processing" || leaseOwner != workerID || !leaseValid {
		return worker.ErrLeaseLost
	}
	challengeID, err := service.ParseID(challengeIDText)
	if err != nil {
		return errCorruptChallenge
	}
	challengeUUID := uuidFromID(challengeID)

	var organizationID, userID, deviceID, keyID string
	var spkiHash, spkiDER []byte
	err = tx.QueryRow(ctx, \`
SELECT c.organization_id::text, c.user_id::text, c.device_id::text, c.key_id::text,
       c.spki_sha256, k.spki_der
FROM device_enrollment_challenges AS c
JOIN devices AS d
  ON d.id = c.device_id AND d.organization_id = c.organization_id AND d.user_id = c.user_id
JOIN device_keys AS k
  ON k.id = c.key_id AND k.device_id = c.device_id AND k.organization_id = c.organization_id
WHERE c.challenge_id = $1
  AND c.consumed_at IS NOT NULL
  AND d.status = 'pending'
  AND k.status = 'pending'
FOR UPDATE OF c, d, k
\`, challengeUUID).Scan(&organizationID, &userID, &deviceID, &keyID, &spkiHash, &spkiDER)
	if err != nil {
		return fmt.Errorf("load pending device for certificate: %w", err)
	}
	var persistedSPKIHash [32]byte
	copy(persistedSPKIHash[:], spkiHash)
	if len(spkiHash) != 32 || sha256.Sum256(spkiDER) != persistedSPKIHash ||
		!bytes.Equal(cert.RawSubjectPublicKeyInfo, spkiDER) {
		return errors.New("certificate public key does not match persisted device key")
	}

	organizationUUID, _ := uuidParam(organizationID)
	userUUID, _ := uuidParam(userID)
	deviceUUID, _ := uuidParam(deviceID)
	keyUUID, _ := uuidParam(keyID)
	var certificateIDText string
	err = tx.QueryRow(ctx, \`
INSERT INTO device_certificates (
  challenge_id, device_id, key_id, organization_id, issuer_id, serial_number,
  certificate_der, profile_version, not_before, not_after, status
)
VALUES ($1, $2, $3, $4, $5, $6::numeric, $7, $8, $9, $10, 'active')
RETURNING id::text
\`, challengeUUID, deviceUUID, keyUUID, organizationUUID, record.IssuerID,
		record.SerialNumber, record.DER, record.ProfileVersion, record.NotBefore, record.NotAfter).Scan(&certificateIDText)
	if err != nil {
		return fmt.Errorf("insert device certificate: %w", err)
	}
	certificateUUID, err := uuidParam(certificateIDText)
	if err != nil {
		return err
	}

	tag, err := tx.Exec(ctx, \`
UPDATE device_keys
SET status = 'active', activated_at = clock_timestamp()
WHERE id = $1 AND device_id = $2 AND organization_id = $3 AND status = 'pending'
\`, keyUUID, deviceUUID, organizationUUID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pending device key could not be activated")
	}

	tag, err = tx.Exec(ctx, \`
UPDATE devices
SET status = 'active'
WHERE id = $1 AND organization_id = $2 AND user_id = $3 AND status = 'pending'
\`, deviceUUID, organizationUUID, userUUID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("pending device could not be activated")
	}

	tag, err = tx.Exec(ctx, \`
UPDATE device_certificate_issuance_jobs
SET status = 'issued',
    certificate_id = $3,
    lease_owner = NULL,
    lease_expires_at = NULL,
    claimed_at = NULL,
    last_error_code = NULL,
    updated_at = clock_timestamp()
WHERE id = $1 AND status = 'processing' AND lease_owner = $2
  AND lease_expires_at > clock_timestamp()
\`, uuidFromID(jobID), workerID, certificateUUID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return worker.ErrLeaseLost
	}

	var sequence int64
	err = tx.QueryRow(ctx, \`
INSERT INTO organization_device_event_counters (organization_id, last_sequence, updated_at)
VALUES ($1, 1, clock_timestamp())
ON CONFLICT (organization_id) DO UPDATE
SET last_sequence = organization_device_event_counters.last_sequence + 1,
    updated_at = clock_timestamp()
RETURNING last_sequence
\`, organizationUUID).Scan(&sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, \`
INSERT INTO device_state_events (
  organization_id, device_id, sequence, actor_user_id, action, reason_code, request_id
)
VALUES ($1, $2, $3, $4, 'certificate_issued', 'certificate_issued', $5)
\`, organizationUUID, deviceUUID, sequence, userUUID, jobID.String())
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}
