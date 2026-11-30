// Package nodelifecycle implements transactional certificate rotation and
// node/certificate lifecycle transitions. Authentication of the calling
// administrator or existing mTLS peer is an upstream responsibility.
package nodelifecycle

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/colinqd/NOVA/control-plane/nodeca"
)

const (
	MaxOverlap = 10 * time.Minute
)

var (
	ErrNotAuthorized = errors.New("nodelifecycle: node or certificate is not authorized")
	ErrInvalidState = errors.New("nodelifecycle: invalid node or certificate state transition")
	ErrIdempotencyConflict = errors.New("nodelifecycle: idempotency key conflicts with prior rotation")
	ErrInvalidOverlap = errors.New("nodelifecycle: overlap must be in (0, 10m]")
)

type Issuer interface {
	Issue(nodeID string, csrDER []byte, lifetime time.Duration) ([]byte, error)
}

type Service struct {
	db *sql.DB
	issuer Issuer
	ca *x509.Certificate
	issuerID string
	leafLifetime time.Duration
	now func() time.Time
}

func New(db *sql.DB, issuer Issuer, ca *x509.Certificate, issuerID string, leafLifetime time.Duration) (*Service, error) {
	if db == nil || issuer == nil || ca == nil || issuerID == "" {
		return nil, errors.New("nodelifecycle: database, issuer, CA certificate and issuer ID are required")
	}
	if leafLifetime <= 0 || leafLifetime > nodeca.DefaultMaxLifetime {
		return nil, errors.New("nodelifecycle: leaf lifetime must be in (0, 24h]")
	}
	return &Service{db:db, issuer:issuer, ca:ca, issuerID:issuerID, leafLifetime:leafLifetime, now:time.Now}, nil
}

type RotationResult struct {
	NodeID string
	OrganizationID string
	PreviousCertificateID string
	CertificateID string
	CertificateDER []byte
	SerialNumber string
	FingerprintSHA256 string
	OverlapUntil time.Time
	NotBefore time.Time
	NotAfter time.Time
}

// Rotate validates the currently authenticated certificate against the
// registry, signs a CSR for the same node, retires the old leaf for a bounded
// overlap, and activates the new leaf in one serializable DB transaction.
// The node generates and retains its private key; only CSR DER is accepted.
func (s *Service) Rotate(ctx context.Context, nodeID, presentedSerial, presentedFingerprint string,
	csrDER []byte, idempotencyKey, actorID, correlationID string, overlap time.Duration) (RotationResult, error) {
	if s == nil || s.db == nil { return RotationResult{}, errors.New("nodelifecycle: service is not configured") }
	if nodeID == "" || presentedSerial == "" || presentedFingerprint == "" || len(csrDER) == 0 ||
		len(csrDER) > nodeca.MaxCSRSize || idempotencyKey == "" || actorID == "" || correlationID == "" {
		return RotationResult{}, errors.New("nodelifecycle: invalid rotation request")
	}
	if overlap <= 0 || overlap > MaxOverlap { return RotationResult{}, ErrInvalidOverlap }
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil { return RotationResult{}, nodeca.ErrInvalidCSR }
	csrHash := sha256.Sum256(csrDER)
	csrHashHex := hex.EncodeToString(csrHash[:])

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation:sql.LevelSerializable})
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: begin rotation: %w", err) }
	defer tx.Rollback()

	// Idempotent retry returns exactly the previously issued public certificate.
	var prior RotationResult
	var priorDER []byte
	var priorCSRHash, priorOldFingerprint string
	err = tx.QueryRowContext(ctx, `SELECT r.node_id::text, r.organization_id::text,
		r.previous_certificate_id::text, r.new_certificate_id::text, r.certificate_der,
		r.new_fingerprint, r.overlap_until, r.csr_sha256, r.previous_fingerprint
		FROM nova_control.node_certificate_rotations r
		WHERE r.idempotency_key=$1::uuid`, idempotencyKey).Scan(
		&prior.NodeID, &prior.OrganizationID, &prior.PreviousCertificateID, &prior.CertificateID,
		&priorDER, &prior.FingerprintSHA256, &prior.OverlapUntil, &priorCSRHash, &priorOldFingerprint)
	if err == nil {
		if prior.NodeID != nodeID || !strings.EqualFold(priorOldFingerprint, presentedFingerprint) ||
			priorCSRHash != csrHashHex {
			return RotationResult{}, ErrIdempotencyConflict
		}
		leaf, parseErr := x509.ParseCertificate(priorDER)
		if parseErr != nil { return RotationResult{}, errors.New("nodelifecycle: stored rotation certificate is corrupt") }
		if err := tx.Commit(); err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: commit idempotent response: %w", err) }
		prior.CertificateDER = append([]byte(nil), priorDER...)
		prior.SerialNumber = strings.ToLower(leaf.SerialNumber.Text(16))
		prior.NotBefore, prior.NotAfter = leaf.NotBefore, leaf.NotAfter
		return prior, nil
	}
	if !errors.Is(err, sql.ErrNoRows) { return RotationResult{}, fmt.Errorf("nodelifecycle: lookup idempotency key: %w", err) }

	var organizationID, nodeState string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text, state
		FROM nova_control.nodes WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&organizationID, &nodeState)
	if errors.Is(err, sql.ErrNoRows) { return RotationResult{}, ErrNotAuthorized }
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: lock node: %w", err) }
	if nodeState != "active" { return RotationResult{}, ErrInvalidState }

	var oldCertID, oldIssuerID, oldSerial, oldFingerprint string
	err = tx.QueryRowContext(ctx, `SELECT c.certificate_id::text, c.issuer_id::text, c.serial_number, c.sha256_fingerprint
		FROM nova_control.node_certificates c
		JOIN nova_control.node_certificate_issuers i ON i.issuer_id=c.issuer_id
		WHERE c.node_id=$1::uuid AND lower(c.serial_number)=lower($2)
		  AND lower(c.sha256_fingerprint)=lower($3) AND c.status='active'
		  AND c.not_before <= CURRENT_TIMESTAMP AND c.not_after > CURRENT_TIMESTAMP
		  AND i.status IN ('active','retiring')
		  AND i.not_before <= CURRENT_TIMESTAMP AND i.not_after > CURRENT_TIMESTAMP
		FOR UPDATE OF c`, nodeID, presentedSerial, presentedFingerprint).Scan(
		&oldCertID, &oldIssuerID, &oldSerial, &oldFingerprint)
	if errors.Is(err, sql.ErrNoRows) { return RotationResult{}, ErrNotAuthorized }
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: lock current certificate: %w", err) }

	caFingerprint := sha256.Sum256(s.ca.Raw)
	caFingerprintHex := hex.EncodeToString(caFingerprint[:])
	var issuerActive bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM nova_control.node_certificate_issuers
		WHERE issuer_id=$1::uuid AND lower(certificate_sha256)=lower($2)
		  AND status='active' AND not_before <= CURRENT_TIMESTAMP AND not_after > CURRENT_TIMESTAMP)`,
		s.issuerID, caFingerprintHex).Scan(&issuerActive)
	if err != nil || !issuerActive {
		return RotationResult{}, errors.New("nodelifecycle: configured signing issuer is not active or fingerprint mismatched")
	}

	der, err := s.issuer.Issue(nodeID, csrDER, s.leafLifetime)
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: certificate signing failed: %w", err) }
	leaf, err := x509.ParseCertificate(der)
	if err != nil { return RotationResult{}, errors.New("nodelifecycle: issuer returned malformed certificate") }
	gotNodeID, err := nodeca.NodeIDFromCertificate(leaf)
	if err != nil || gotNodeID != nodeID { return RotationResult{}, errors.New("nodelifecycle: issuer returned mismatched node identity") }
	roots := x509.NewCertPool()
	roots.AddCert(s.ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots:roots, CurrentTime:s.now(), KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return RotationResult{}, fmt.Errorf("nodelifecycle: issued certificate failed CA verification: %w", err)
	}

	newCertID, err := newUUID()
	if err != nil { return RotationResult{}, err }
	rotationID, err := newUUID()
	if err != nil { return RotationResult{}, err }
	fingerprint := sha256.Sum256(der)
	fingerprintHex := hex.EncodeToString(fingerprint[:])
	serial := strings.ToLower(leaf.SerialNumber.Text(16))
	now := s.now().UTC()
	overlapUntil := now.Add(overlap)

	retire, err := tx.ExecContext(ctx, `UPDATE nova_control.node_certificates
		SET status='retiring', overlap_until=$2
		WHERE certificate_id=$1::uuid AND status='active'`, oldCertID, overlapUntil)
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: retire previous certificate: %w", err) }
	if n, e := retire.RowsAffected(); e != nil || n != 1 { return RotationResult{}, ErrInvalidState }

	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_certificates
		(certificate_id, node_id, issuer_id, serial_number, sha256_fingerprint, status,
		 not_before, not_after, issued_at, activated_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, 'active', $6, $7, $8, $8)`,
		newCertID, nodeID, s.issuerID, serial, fingerprintHex, leaf.NotBefore, leaf.NotAfter, now)
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: persist replacement certificate: %w", err) }

	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_certificate_rotations
		(rotation_id, idempotency_key, node_id, organization_id, previous_certificate_id,
		 new_certificate_id, previous_fingerprint, new_fingerprint, csr_sha256, certificate_der, overlap_until)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
		 $6::uuid, $7, $8, $9, $10, $11)`,
		rotationID, idempotencyKey, nodeID, organizationID, oldCertID, newCertID,
		oldFingerprint, fingerprintHex, csrHashHex, der, overlapUntil)
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: persist rotation result: %w", err) }

	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_registry_audit
		(node_id, organization_id, action, certificate_id, actor_id, correlation_id, details)
		VALUES ($1::uuid, $2::uuid, 'certificate_rotated', $3::uuid, $4, $5, $6::jsonb)`,
		nodeID, organizationID, newCertID, actorID, correlationID,
		fmt.Sprintf(`{"previous_certificate_id":"%s","previous_fingerprint":"%s","new_fingerprint":"%s","overlap_until":"%s"}`,
			oldCertID, oldFingerprint, fingerprintHex, overlapUntil.Format(time.RFC3339Nano)))
	if err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: audit rotation: %w", err) }
	if err := appendOutbox(ctx, tx, nodeID, organizationID, "certificate_rotated", fmt.Sprintf(`{"certificate_id":"%s","fingerprint":"%s"}`, newCertID, fingerprintHex)); err != nil { return RotationResult{}, err }

	if err := tx.Commit(); err != nil { return RotationResult{}, fmt.Errorf("nodelifecycle: commit rotation: %w", err) }
	return RotationResult{NodeID:nodeID, OrganizationID:organizationID, PreviousCertificateID:oldCertID,
		CertificateID:newCertID, CertificateDER:append([]byte(nil), der...), SerialNumber:serial,
		FingerprintSHA256:fingerprintHex, OverlapUntil:overlapUntil, NotBefore:leaf.NotBefore, NotAfter:leaf.NotAfter}, nil
}

func (s *Service) SuspendNode(ctx context.Context, nodeID, actorID, correlationID string) error {
	return s.transitionNode(ctx, nodeID, "active", "suspended", actorID, correlationID, "node_suspended")
}

func (s *Service) ResumeNode(ctx context.Context, nodeID, actorID, correlationID string) error {
	if s == nil || s.db == nil { return errors.New("nodelifecycle: service is not configured") }
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation:sql.LevelSerializable})
	if err != nil { return fmt.Errorf("nodelifecycle: begin resume: %w", err) }
	defer tx.Rollback()
	var org, state string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text, state FROM nova_control.nodes WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&org, &state)
	if errors.Is(err, sql.ErrNoRows) { return ErrNotAuthorized }
	if err != nil { return fmt.Errorf("nodelifecycle: lock node: %w", err) }
	if state != "suspended" { return ErrInvalidState }
	var hasValidCert bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM nova_control.node_certificates c
		JOIN nova_control.node_certificate_issuers i ON i.issuer_id=c.issuer_id
		WHERE c.node_id=$1::uuid AND c.status='active'
		  AND c.not_before <= CURRENT_TIMESTAMP AND c.not_after > CURRENT_TIMESTAMP
		  AND i.status IN ('active','retiring')
		  AND i.not_before <= CURRENT_TIMESTAMP AND i.not_after > CURRENT_TIMESTAMP)`, nodeID).Scan(&hasValidCert)
	if err != nil || !hasValidCert { return errors.New("nodelifecycle: cannot resume without a valid active certificate") }
	if err := updateNodeState(ctx, tx, nodeID, "suspended", "active"); err != nil { return err }
	if err := appendAudit(ctx, tx, nodeID, org, "node_resumed", actorID, correlationID, "{}"); err != nil { return err }
	if err := appendOutbox(ctx, tx, nodeID, org, "node_resumed", "{}"); err != nil { return err }
	if err := tx.Commit(); err != nil { return fmt.Errorf("nodelifecycle: commit resume: %w", err) }
	return nil
}

func (s *Service) RevokeNode(ctx context.Context, nodeID, actorID, correlationID, reason string) error {
	if s == nil || s.db == nil { return errors.New("nodelifecycle: service is not configured") }
	if reason == "" || len(reason) > 512 { return errors.New("nodelifecycle: revocation reason is required and must be <=512 bytes") }
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation:sql.LevelSerializable})
	if err != nil { return fmt.Errorf("nodelifecycle: begin revoke: %w", err) }
	defer tx.Rollback()
	var org, state string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text, state FROM nova_control.nodes WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&org, &state)
	if errors.Is(err, sql.ErrNoRows) { return ErrNotAuthorized }
	if err != nil { return fmt.Errorf("nodelifecycle: lock node: %w", err) }
	if state == "revoked" { return ErrInvalidState }
	now := s.now().UTC()
	_, err = tx.ExecContext(ctx, `UPDATE nova_control.nodes SET state='revoked', revoked_at=$2, updated_at=$2 WHERE node_id=$1::uuid`, nodeID, now)
	if err != nil { return fmt.Errorf("nodelifecycle: revoke node: %w", err) }
	_, err = tx.ExecContext(ctx, `UPDATE nova_control.node_certificates
		SET status='revoked', revoked_at=$2, overlap_until=NULL
		WHERE node_id=$1::uuid AND status IN ('active','retiring')`, nodeID, now)
	if err != nil { return fmt.Errorf("nodelifecycle: revoke node certificates: %w", err) }
	_, err = tx.ExecContext(ctx, `UPDATE nova_control.node_enrollment_tokens
		SET revoked_at=$2 WHERE node_id=$1::uuid AND consumed_at IS NULL AND revoked_at IS NULL`, nodeID, now)
	if err != nil { return fmt.Errorf("nodelifecycle: revoke outstanding enrollment tokens: %w", err) }
	details := fmt.Sprintf(`{"reason":"%s"}`, escapeJSON(reason))
	if err := appendAudit(ctx, tx, nodeID, org, "node_revoked", actorID, correlationID, details); err != nil { return err }
	if err := appendOutbox(ctx, tx, nodeID, org, "node_revoked", details); err != nil { return err }
	if err := tx.Commit(); err != nil { return fmt.Errorf("nodelifecycle: commit revoke: %w", err) }
	return nil
}

func (s *Service) RevokeCertificate(ctx context.Context, nodeID, serial, fingerprint, actorID, correlationID, reason string) error {
	if s == nil || s.db == nil { return errors.New("nodelifecycle: service is not configured") }
	if nodeID == "" || serial == "" || fingerprint == "" || actorID == "" || correlationID == "" || reason == "" || len(reason) > 512 {
		return errors.New("nodelifecycle: invalid certificate revocation request")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation:sql.LevelSerializable})
	if err != nil { return fmt.Errorf("nodelifecycle: begin certificate revoke: %w", err) }
	defer tx.Rollback()
	var org string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text FROM nova_control.nodes WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) { return ErrNotAuthorized }
	if err != nil { return fmt.Errorf("nodelifecycle: lock node: %w", err) }
	var certID string
	err = tx.QueryRowContext(ctx, `UPDATE nova_control.node_certificates
		SET status='revoked', revoked_at=CURRENT_TIMESTAMP, overlap_until=NULL
		WHERE node_id=$1::uuid AND lower(serial_number)=lower($2)
		  AND lower(sha256_fingerprint)=lower($3) AND status IN ('active','retiring')
		RETURNING certificate_id::text`, nodeID, serial, fingerprint).Scan(&certID)
	if errors.Is(err, sql.ErrNoRows) { return ErrNotAuthorized }
	if err != nil { return fmt.Errorf("nodelifecycle: revoke certificate: %w", err) }
	details := fmt.Sprintf(`{"reason":"%s","fingerprint":"%s","serial":"%s"}`, escapeJSON(reason), strings.ToLower(fingerprint), strings.ToLower(serial))
	if err := appendAudit(ctx, tx, nodeID, org, "certificate_revoked", actorID, correlationID, details); err != nil { return err }
	if err := appendOutbox(ctx, tx, nodeID, org, "certificate_revoked", details); err != nil { return err }
	if err := tx.Commit(); err != nil { return fmt.Errorf("nodelifecycle: commit certificate revoke: %w", err) }
	return nil
}

func (s *Service) transitionNode(ctx context.Context, nodeID, from, to, actorID, correlationID, action string) error {
	if s == nil || s.db == nil { return errors.New("nodelifecycle: service is not configured") }
	if nodeID == "" || actorID == "" || correlationID == "" { return errors.New("nodelifecycle: node, actor and correlation IDs are required") }
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation:sql.LevelSerializable})
	if err != nil { return fmt.Errorf("nodelifecycle: begin transition: %w", err) }
	defer tx.Rollback()
	var org, state string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text, state FROM nova_control.nodes WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&org, &state)
	if errors.Is(err, sql.ErrNoRows) { return ErrNotAuthorized }
	if err != nil { return fmt.Errorf("nodelifecycle: lock node: %w", err) }
	if state != from { return ErrInvalidState }
	if err := updateNodeState(ctx, tx, nodeID, from, to); err != nil { return err }
	if err := appendAudit(ctx, tx, nodeID, org, action, actorID, correlationID, "{}"); err != nil { return err }
	if action == "node_suspended" { if err := appendOutbox(ctx, tx, nodeID, org, action, "{}"); err != nil { return err } }
	if err := tx.Commit(); err != nil { return fmt.Errorf("nodelifecycle: commit transition: %w", err) }
	return nil
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}
func updateNodeState(ctx context.Context, tx executor, nodeID, from, to string) error {
	res, err := tx.ExecContext(ctx, `UPDATE nova_control.nodes SET state=$3, updated_at=CURRENT_TIMESTAMP,
		suspended_at=CASE WHEN $3='suspended' THEN CURRENT_TIMESTAMP WHEN $3='active' THEN NULL ELSE suspended_at END
		WHERE node_id=$1::uuid AND state=$2`, nodeID, from, to)
	if err != nil { return fmt.Errorf("nodelifecycle: update node state: %w", err) }
	n, err := res.RowsAffected()
	if err != nil || n != 1 { return ErrInvalidState }
	return nil
}
func appendOutbox(ctx context.Context, tx executor, nodeID, org, eventType, payload string) error {
	eventID, err := newUUID()
	if err != nil { return err }
	var sequence uint64
	if err = tx.QueryRowContext(ctx, `UPDATE nova_control.node_revocation_sequence
		SET last_sequence_id=last_sequence_id+1 WHERE singleton=TRUE RETURNING last_sequence_id`).Scan(&sequence); err != nil {
		return fmt.Errorf("nodelifecycle: allocate outbox sequence: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_revocation_outbox
		(sequence_id, event_id, node_id, organization_id, event_type, payload)
		VALUES ($1, $2::uuid, $3::uuid, $4::uuid, $5, $6::jsonb)`, sequence, eventID, nodeID, org, eventType, payload)
	if err != nil { return fmt.Errorf("nodelifecycle: append revocation outbox event: %w", err) }
	return nil
}
func appendAudit(ctx context.Context, tx executor, nodeID, org, action, actor, correlation, details string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO nova_control.node_registry_audit
		(node_id, organization_id, action, actor_id, correlation_id, details)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb)`, nodeID, org, action, actor, correlation, details)
	if err != nil { return fmt.Errorf("nodelifecycle: append audit: %w", err) }
	return nil
}
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil { return "", fmt.Errorf("nodelifecycle: generate UUID: %w", err) }
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
func escapeJSON(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r", "\t", "\\t")
	return r.Replace(s)
}
