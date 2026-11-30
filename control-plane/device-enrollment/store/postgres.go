// Package store provides PostgreSQL persistence for NOVA device enrollment.
package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	protocol "github.com/colinqd/NOVA/control-plane/device-enrollment/protocol"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

var errCorruptChallenge = errors.New("corrupt enrollment challenge record")

type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) (*PostgresStore, error) {
	if pool == nil {
		return nil, errors.New("nil PostgreSQL pool")
	}
	return &PostgresStore{pool: pool}, nil
}

var _ service.Store = (*PostgresStore)(nil)

func beginTenantTx(ctx context.Context, pool *pgxpool.Pool, principal service.Principal) (pgx.Tx, error) {
	if _, err := service.ParseID(principal.OrganizationID); err != nil {
		return nil, service.ErrEnrollmentRejected
	}
	if _, err := service.ParseID(principal.UserID); err != nil {
		return nil, service.ErrEnrollmentRejected
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
SELECT
  set_config('nova.organization_id', $1, true),
  set_config('nova.user_id', $2, true)
`, principal.OrganizationID, principal.UserID); err != nil {
		_ = tx.Rollback(context.Background())
		return nil, fmt.Errorf("establish transaction-local tenant context: %w", err)
	}
	return tx, nil
}

const challengeSelect = `
SELECT
  c.challenge_id::text,
  c.organization_id::text,
  c.user_id::text,
  c.device_id::text,
  c.key_id::text,
  c.audience,
  d.platform,
  c.nonce,
  c.spki_sha256,
  c.csr_sha256,
  c.purpose,
  c.expires_at,
  k.spki_der,
  (c.consumed_at IS NOT NULL),
  (c.expires_at > clock_timestamp())
FROM device_enrollment_challenges AS c
JOIN devices AS d
  ON d.id = c.device_id AND d.organization_id = c.organization_id
JOIN device_keys AS k
  ON k.id = c.key_id AND k.device_id = c.device_id AND k.organization_id = c.organization_id
`

type challengeRow interface {
	Scan(dest ...any) error
}

func uuidParam(value string) (pgtype.UUID, error) {
	id, err := service.ParseID(value)
	if err != nil {
		return pgtype.UUID{}, err
	}
	return pgtype.UUID{Bytes: [16]byte(id), Valid: true}, nil
}

func uuidFromID(id service.ID) pgtype.UUID {
	return pgtype.UUID{Bytes: [16]byte(id), Valid: true}
}

func scanChallenge(row challengeRow) (service.Challenge, bool, bool, error) {
	var challenge service.Challenge
	var challengeID, organizationID, userID, deviceID, keyID string
	var nonce, spkiHash, csrHash, spkiDER []byte
	var purpose int16
	var expiresAt time.Time
	var consumed, unexpired bool

	err := row.Scan(
		&challengeID, &organizationID, &userID, &deviceID, &keyID,
		&challenge.Audience, &challenge.Platform, &nonce, &spkiHash, &csrHash,
		&purpose, &expiresAt, &spkiDER, &consumed, &unexpired,
	)
	if err != nil {
		return service.Challenge{}, false, false, err
	}

	id, err := service.ParseID(challengeID)
	if err != nil {
		return service.Challenge{}, false, false, errCorruptChallenge
	}
	if _, err := service.ParseID(organizationID); err != nil {
		return service.Challenge{}, false, false, errCorruptChallenge
	}
	if _, err := service.ParseID(userID); err != nil {
		return service.Challenge{}, false, false, errCorruptChallenge
	}
	if _, err := service.ParseID(deviceID); err != nil {
		return service.Challenge{}, false, false, errCorruptChallenge
	}
	if _, err := service.ParseID(keyID); err != nil {
		return service.Challenge{}, false, false, errCorruptChallenge
	}
	if len(nonce) != 32 || len(spkiHash) != 32 || len(csrHash) != 32 || len(spkiDER) == 0 || expiresAt.UnixMilli() <= 0 {
		return service.Challenge{}, false, false, errCorruptChallenge
	}

	challenge.ID = id
	challenge.OrganizationID = organizationID
	challenge.UserID = userID
	challenge.DeviceID = deviceID
	challenge.KeyID = keyID
	copy(challenge.Nonce[:], nonce)
	copy(challenge.SPKIHash[:], spkiHash)
	copy(challenge.CSRHash[:], csrHash)
	challenge.SPKIDER = append([]byte(nil), spkiDER...)
	challenge.Purpose = protocol.Purpose(purpose)
	challenge.ExpiresAtUnixMS = uint64(expiresAt.UnixMilli())
	return challenge, consumed, unexpired, nil
}

// CreateChallenge persists the pending device, its first key generation and
// its one-time challenge in a single transaction.
func (s *PostgresStore) CreateChallenge(ctx context.Context, challenge service.Challenge, idempotencyKey string) (service.Challenge, error) {
	if err := validateChallenge(challenge, idempotencyKey); err != nil {
		return service.Challenge{}, err
	}
	tx, err := beginTenantTx(ctx, s.pool, service.Principal{OrganizationID: challenge.OrganizationID, UserID: challenge.UserID})
	if err != nil {
		return service.Challenge{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	principal := service.Principal{
		OrganizationID: challenge.OrganizationID,
		UserID:         challenge.UserID,
	}
	if err := ensureActivePrincipal(ctx, tx, principal); err != nil {
		_ = tx.Rollback(context.Background())
		return service.Challenge{}, err
	}

	challengeUUID := uuidFromID(challenge.ID)
	deviceUUID, _ := uuidParam(challenge.DeviceID)
	keyUUID, _ := uuidParam(challenge.KeyID)
	organizationUUID, _ := uuidParam(challenge.OrganizationID)
	userUUID, _ := uuidParam(challenge.UserID)

	_, err = tx.Exec(ctx, `
INSERT INTO devices (id, user_id, organization_id, platform, public_key, status)
VALUES ($1, $2, $3, $4, $5, 'pending')
`, deviceUUID, userUUID, organizationUUID, challenge.Platform, challenge.SPKIDER)
	if err != nil {
		_ = tx.Rollback(context.Background())
		return s.recoverIdempotency(ctx, challenge, idempotencyKey, err)
	}

	_, err = tx.Exec(ctx, `
INSERT INTO device_keys (id, device_id, organization_id, spki_der, spki_sha256, algorithm, status)
VALUES ($1, $2, $3, $4, $5, 'ecdsa-p256-sha256', 'pending')
`, keyUUID, deviceUUID, organizationUUID, challenge.SPKIDER, challenge.SPKIHash[:])
	if err != nil {
		_ = tx.Rollback(context.Background())
		return s.recoverIdempotency(ctx, challenge, idempotencyKey, err)
	}

	_, err = tx.Exec(ctx, `
INSERT INTO device_enrollment_challenges (
  challenge_id, organization_id, user_id, device_id, key_id, audience,
  nonce, spki_sha256, csr_sha256, purpose, idempotency_key, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
`, challengeUUID, organizationUUID, userUUID, deviceUUID, keyUUID,
		challenge.Audience, challenge.Nonce[:], challenge.SPKIHash[:], challenge.CSRHash[:],
		int16(challenge.Purpose), idempotencyKey,
		time.UnixMilli(int64(challenge.ExpiresAtUnixMS)).UTC())
	if err != nil {
		_ = tx.Rollback(context.Background())
		return s.recoverIdempotency(ctx, challenge, idempotencyKey, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return s.recoverIdempotency(ctx, challenge, idempotencyKey, err)
	}
	return challenge, nil
}

func (s *PostgresStore) recoverIdempotency(ctx context.Context, requested service.Challenge, key string, originalErr error) (service.Challenge, error) {
	existing, consumed, unexpired, err := s.getChallengeByIdempotency(ctx, service.Principal{
		OrganizationID: requested.OrganizationID,
		UserID:         requested.UserID,
	}, key)
	if err != nil {
		return service.Challenge{}, originalErr
	}
	if consumed || !unexpired ||
		existing.Audience != requested.Audience ||
		existing.Platform != requested.Platform ||
		existing.SPKIHash != requested.SPKIHash ||
		existing.CSRHash != requested.CSRHash ||
		string(existing.SPKIDER) != string(requested.SPKIDER) {
		return service.Challenge{}, service.ErrIdempotencyConflict
	}
	return existing, nil
}

func (s *PostgresStore) getChallengeByIdempotency(ctx context.Context, principal service.Principal, key string) (service.Challenge, bool, bool, error) {
	orgUUID, err := uuidParam(principal.OrganizationID)
	if err != nil {
		return service.Challenge{}, false, false, err
	}
	userUUID, err := uuidParam(principal.UserID)
	if err != nil {
		return service.Challenge{}, false, false, err
	}
	tx, err := beginTenantTx(ctx, s.pool, principal)
	if err != nil {
		return service.Challenge{}, false, false, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	row := tx.QueryRow(ctx, challengeSelect+`
WHERE c.organization_id = $1 AND c.user_id = $2 AND c.idempotency_key = $3
`, orgUUID, userUUID, key)
	challenge, consumed, unexpired, err := scanChallenge(row)
	if err != nil {
		return service.Challenge{}, false, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return service.Challenge{}, false, false, err
	}
	return challenge, consumed, unexpired, nil
}

// GetChallenge returns only a challenge visible to the authenticated tenant/user.
// The nonce is public challenge material and must not be logged.
func (s *PostgresStore) GetChallenge(ctx context.Context, principal service.Principal, challengeID service.ID) (service.Challenge, error) {
	tx, err := beginTenantTx(ctx, s.pool, principal)
	if err != nil {
		return service.Challenge{}, service.ErrEnrollmentRejected
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	row := tx.QueryRow(ctx, challengeSelect+`
WHERE c.challenge_id = $1 AND c.organization_id = $2 AND c.user_id = $3
`, uuidFromID(challengeID), principal.OrganizationID, principal.UserID)
	challenge, _, _, err := scanChallenge(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return service.Challenge{}, service.ErrEnrollmentRejected
	}
	if err != nil {
		return service.Challenge{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return service.Challenge{}, err
	}
	return challenge, nil
}

// ConsumeAndEnqueue atomically consumes a valid challenge, inserts the CA
// issuance outbox job and appends one organization-sequenced state event.
func (s *PostgresStore) ConsumeAndEnqueue(ctx context.Context, challengeID service.ID, principal service.Principal, spkiHash, csrHash [32]byte, jobID service.ID) error {
	if challengeID == (service.ID{}) || jobID == (service.ID{}) {
		return service.ErrEnrollmentRejected
	}
	challengeUUID := uuidFromID(challengeID)
	jobUUID := uuidFromID(jobID)
	organizationUUID, err := uuidParam(principal.OrganizationID)
	if err != nil {
		return service.ErrEnrollmentRejected
	}
	userUUID, err := uuidParam(principal.UserID)
	if err != nil {
		return service.ErrEnrollmentRejected
	}

	tx, err := beginTenantTx(ctx, s.pool, principal)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if err := ensureActivePrincipal(ctx, tx, principal); err != nil {
		return service.ErrEnrollmentRejected
	}

	var deviceID string
	err = tx.QueryRow(ctx, `
UPDATE device_enrollment_challenges AS c
SET consumed_at = clock_timestamp()
FROM devices AS d, device_keys AS k
WHERE c.challenge_id = $1
  AND c.organization_id = $2
  AND c.user_id = $3
  AND c.spki_sha256 = $4
  AND c.csr_sha256 = $5
  AND c.purpose = 1
  AND c.consumed_at IS NULL
  AND c.expires_at > clock_timestamp()
  AND d.id = c.device_id
  AND d.organization_id = c.organization_id
  AND d.user_id = c.user_id
  AND d.status = 'pending'
  AND k.id = c.key_id
  AND k.device_id = c.device_id
  AND k.organization_id = c.organization_id
  AND k.status = 'pending'
  AND k.spki_sha256 = c.spki_sha256
RETURNING c.device_id::text
`, challengeUUID, organizationUUID, userUUID, spkiHash[:], csrHash[:]).Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return service.ErrEnrollmentRejected
	}
	if err != nil {
		return fmt.Errorf("consume enrollment challenge: %w", err)
	}

	_, err = tx.Exec(ctx, `
INSERT INTO device_certificate_issuance_jobs (id, challenge_id, status)
VALUES ($1, $2, 'pending')
`, jobUUID, challengeUUID)
	if err != nil {
		return fmt.Errorf("enqueue certificate issuance: %w", err)
	}

	var sequence int64
	err = tx.QueryRow(ctx, `
INSERT INTO organization_device_event_counters (organization_id, last_sequence, updated_at)
VALUES ($1, 1, clock_timestamp())
ON CONFLICT (organization_id) DO UPDATE
SET last_sequence = organization_device_event_counters.last_sequence + 1,
    updated_at = clock_timestamp()
RETURNING last_sequence
`, organizationUUID).Scan(&sequence)
	if err != nil {
		return fmt.Errorf("allocate organization event sequence: %w", err)
	}

	deviceUUID, err := uuidParam(deviceID)
	if err != nil {
		return fmt.Errorf("parse consumed device ID: %w", err)
	}
	_, err = tx.Exec(ctx, `
INSERT INTO device_state_events (
  organization_id, device_id, sequence, actor_user_id, action, reason_code, request_id
)
VALUES ($1, $2, $3, $4, 'enrollment_accepted', 'proof_of_possession_verified', $5)
`, organizationUUID, deviceUUID, sequence, userUUID, challengeID.String())
	if err != nil {
		return fmt.Errorf("append device state event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit enrollment completion: %w", err)
	}
	return nil
}

func ensureActivePrincipal(ctx context.Context, tx pgx.Tx, principal service.Principal) error {
	orgUUID, err := uuidParam(principal.OrganizationID)
	if err != nil {
		return service.ErrEnrollmentRejected
	}
	userUUID, err := uuidParam(principal.UserID)
	if err != nil {
		return service.ErrEnrollmentRejected
	}
	var active bool
	err = tx.QueryRow(ctx, `
SELECT public.nova_assert_active_principal(
  $1, $2,
  nullif(current_setting('nova.organization_id', true), '')::uuid,
  nullif(current_setting('nova.user_id', true), '')::uuid
)
`, orgUUID, userUUID).Scan(&active)
	if err != nil {
		return fmt.Errorf("check active tenant principal: %w", err)
	}
	if !active {
		return service.ErrEnrollmentRejected
	}
	return nil
}

func validateChallenge(challenge service.Challenge, idempotencyKey string) error {
	if challenge.ID == (service.ID{}) || challenge.DeviceID == "" || challenge.KeyID == "" ||
		len(idempotencyKey) == 0 || len(idempotencyKey) > 128 || strings.IndexByte(idempotencyKey, 0) >= 0 ||
		challenge.Audience == "" || len(challenge.Audience) > 255 || !utf8.ValidString(challenge.Audience) ||
		len(challenge.SPKIDER) == 0 || challenge.Nonce == ([32]byte{}) ||
		challenge.Purpose != protocol.PurposeInitialEnrollment || challenge.ExpiresAtUnixMS == 0 ||
		challenge.ExpiresAtUnixMS > uint64(1<<63-1) || challenge.CSRHash == ([32]byte{}) ||
		sha256.Sum256(challenge.SPKIDER) != challenge.SPKIHash {
		return service.ErrInvalidRequest
	}
	if _, err := service.ParseID(challenge.OrganizationID); err != nil {
		return service.ErrInvalidRequest
	}
	if _, err := service.ParseID(challenge.UserID); err != nil {
		return service.ErrInvalidRequest
	}
	if _, err := service.ParseID(challenge.DeviceID); err != nil {
		return service.ErrInvalidRequest
	}
	if _, err := service.ParseID(challenge.KeyID); err != nil {
		return service.ErrInvalidRequest
	}
	if challenge.Platform != "android" && challenge.Platform != "ios" &&
		challenge.Platform != "windows" && challenge.Platform != "macos" && challenge.Platform != "linux" {
		return service.ErrInvalidRequest
	}
	return nil
}
