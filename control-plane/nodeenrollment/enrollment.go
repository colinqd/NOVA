// Package nodeenrollment implements one-time, node-bound enrollment and
// certificate activation. Node private keys are generated and retained by the
// node; only a CSR crosses this boundary.
package nodeenrollment

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/colinqd/NOVA/control-plane/nodeca"
)

const (
	TokenBytes = 32
	MaxTokenTTL = 15 * time.Minute
)

var (
	ErrInvalidToken = errors.New("nodeenrollment: enrollment token is invalid, expired, consumed or revoked")
	ErrInvalidState = errors.New("nodeenrollment: node is not pending enrollment")
	ErrIdempotencyConflict = errors.New("nodeenrollment: idempotency key was already used for a different request")
)

type TokenHasher interface { Digest(token []byte) [32]byte }

// HMACSHA256Hasher uses an independently managed server-side pepper. Do not
// store the pepper in PostgreSQL or source control.
type HMACSHA256Hasher struct { key []byte }

func NewHMACSHA256Hasher(key []byte) (*HMACSHA256Hasher, error) {
	if len(key) < 32 { return nil, errors.New("nodeenrollment: HMAC key must contain at least 32 bytes") }
	return &HMACSHA256Hasher{key: append([]byte(nil), key...)}, nil
}
func (h *HMACSHA256Hasher) Digest(token []byte) [32]byte {
	mac := hmac.New(sha256.New, h.key)
	_, _ = mac.Write(token)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

type Issuer interface { Issue(nodeID string, csrDER []byte, lifetime time.Duration) ([]byte, error) }

type Service struct {
	db *sql.DB
	hasher TokenHasher
	issuer Issuer
	ca *x509.Certificate
	issuerID string
	leafLifetime time.Duration
	now func() time.Time
}

func New(db *sql.DB, hasher TokenHasher, issuer Issuer, ca *x509.Certificate, issuerID string, leafLifetime time.Duration) (*Service, error) {
	if db == nil || hasher == nil || issuer == nil || ca == nil || issuerID == "" {
		return nil, errors.New("nodeenrollment: database, token hasher, issuer, CA certificate and issuer ID are required")
	}
	if leafLifetime <= 0 || leafLifetime > nodeca.DefaultMaxLifetime {
		return nil, errors.New("nodeenrollment: leaf lifetime must be in (0, 24h]")
	}
	return &Service{db:db, hasher:hasher, issuer:issuer, ca:ca, issuerID:issuerID, leafLifetime:leafLifetime, now:time.Now}, nil
}

type EnrollmentGrant struct {
	Token string
	TokenID string
	NodeID string
	ExpiresAt time.Time
}

// CreateToken creates a cryptographically random 256-bit bearer token. The
// plaintext is returned once; only an HMAC digest is stored.
func (s *Service) CreateToken(ctx context.Context, nodeID, organizationID, actorID, correlationID string, ttl time.Duration) (EnrollmentGrant, error) {
	if s == nil || s.db == nil { return EnrollmentGrant{}, errors.New("nodeenrollment: service is not configured") }
	if nodeID == "" || organizationID == "" || actorID == "" || correlationID == "" || ttl <= 0 || ttl > MaxTokenTTL {
		return EnrollmentGrant{}, errors.New("nodeenrollment: invalid token request")
	}
	raw := make([]byte, TokenBytes)
	if _, err := rand.Read(raw); err != nil { return EnrollmentGrant{}, fmt.Errorf("nodeenrollment: generate token: %w", err) }
	token := base64.RawURLEncoding.EncodeToString(raw)
	digest := s.hasher.Digest(raw)
	tokenID, err := newUUID()
	if err != nil { return EnrollmentGrant{}, err }
	expires := s.now().UTC().Add(ttl)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return EnrollmentGrant{}, fmt.Errorf("nodeenrollment: begin token transaction: %w", err) }
	defer tx.Rollback()

	var storedOrg, state string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text, state FROM nova_control.nodes WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&storedOrg, &state)
	if err != nil { return EnrollmentGrant{}, fmt.Errorf("nodeenrollment: load pending node: %w", err) }
	if storedOrg != organizationID || state != "pending" { return EnrollmentGrant{}, ErrInvalidState }

	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_enrollment_tokens
		(token_id, token_digest, node_id, organization_id, purpose, expires_at, created_by)
		VALUES ($1::uuid, $2, $3::uuid, $4::uuid, 'node_enrollment', $5, $6)`,
		tokenID, digest[:], nodeID, organizationID, expires, actorID)
	if err != nil { return EnrollmentGrant{}, fmt.Errorf("nodeenrollment: persist token digest: %w", err) }
	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_registry_audit
		(node_id, organization_id, action, actor_id, correlation_id, details)
		VALUES ($1::uuid, $2::uuid, 'enrollment_token_created', $3, $4, '{}'::jsonb)`,
		nodeID, organizationID, actorID, correlationID)
	if err != nil { return EnrollmentGrant{}, fmt.Errorf("nodeenrollment: audit token creation: %w", err) }
	if err := tx.Commit(); err != nil { return EnrollmentGrant{}, fmt.Errorf("nodeenrollment: commit token: %w", err) }
	return EnrollmentGrant{Token:token, TokenID:tokenID, NodeID:nodeID, ExpiresAt:expires}, nil
}

type IssuedCertificate struct {
	NodeID string
	OrganizationID string
	CertificateID string
	CertificateDER []byte
	SerialNumber string
	FingerprintSHA256 string
	NotBefore time.Time
	NotAfter time.Time
}

// Enroll consumes the one-time token and performs issuance, registry writes,
// node activation and audit append in one database transaction. The signer is
// called while the node/token rows are locked; production KMS adapters must
// enforce their own short timeout. The node private key is never accepted.
func (s *Service) Enroll(ctx context.Context, token string, csrDER []byte, idempotencyKey, actorID, correlationID string) (IssuedCertificate, error) {
	if s == nil || s.db == nil { return IssuedCertificate{}, errors.New("nodeenrollment: service is not configured") }
	if token == "" || len(csrDER) == 0 || len(csrDER) > nodeca.MaxCSRSize || idempotencyKey == "" || actorID == "" || correlationID == "" {
		return IssuedCertificate{}, errors.New("nodeenrollment: invalid enrollment request")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != TokenBytes { return IssuedCertificate{}, ErrInvalidToken }
	digest := s.hasher.Digest(raw)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: begin issuance transaction: %w", err) }
	defer tx.Rollback()

	csrHash := sha256.Sum256(csrDER)
	// A committed response may have been lost. Return the exact prior public
	// certificate only for the same token, idempotency key and CSR.
	var priorNode, priorOrg, priorCertID string
	var priorDER, priorDigest []byte
	var priorCSRHash string
	priorErr := tx.QueryRowContext(ctx, `SELECT i.node_id::text, i.organization_id::text, i.certificate_id::text,
		i.certificate_der, t.token_digest, i.csr_sha256
		FROM nova_control.node_enrollment_issuances i
		JOIN nova_control.node_enrollment_tokens t ON t.token_id=i.token_id
		WHERE i.idempotency_key=$1::uuid`, idempotencyKey).Scan(&priorNode, &priorOrg, &priorCertID, &priorDER, &priorDigest, &priorCSRHash)
	if priorErr == nil {
		if !hmac.Equal(priorDigest, digest[:]) || priorCSRHash != hex.EncodeToString(csrHash[:]) { return IssuedCertificate{}, ErrIdempotencyConflict }
		leaf, parseErr := x509.ParseCertificate(priorDER); if parseErr != nil { return IssuedCertificate{}, errors.New("nodeenrollment: stored idempotent certificate is corrupt") }
		if err := tx.Commit(); err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: commit idempotent response: %w", err) }
		fp := sha256.Sum256(priorDER)
		return IssuedCertificate{NodeID:priorNode, OrganizationID:priorOrg, CertificateID:priorCertID, CertificateDER:priorDER,
			SerialNumber:strings.ToLower(leaf.SerialNumber.Text(16)), FingerprintSHA256:hex.EncodeToString(fp[:]), NotBefore:leaf.NotBefore, NotAfter:leaf.NotAfter}, nil
	}
	if !errors.Is(priorErr, sql.ErrNoRows) { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: check idempotency key: %w", priorErr) }

	var nodeID, organizationID, tokenID string
	err = tx.QueryRowContext(ctx, `UPDATE nova_control.node_enrollment_tokens
		SET consumed_at=CURRENT_TIMESTAMP
		WHERE token_digest=$1 AND purpose='node_enrollment'
		  AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
		RETURNING token_id::text, node_id::text, organization_id::text`, digest[:]).Scan(&tokenID, &nodeID, &organizationID)
	if err != nil { return IssuedCertificate{}, ErrInvalidToken }

	var storedOrg, state string
	err = tx.QueryRowContext(ctx, `SELECT organization_id::text, state FROM nova_control.nodes
		WHERE node_id=$1::uuid FOR UPDATE`, nodeID).Scan(&storedOrg, &state)
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: load node: %w", err) }
	if storedOrg != organizationID || state != "pending" { return IssuedCertificate{}, ErrInvalidState }

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil { return IssuedCertificate{}, nodeca.ErrInvalidCSR }
	der, err := s.issuer.Issue(nodeID, csrDER, s.leafLifetime)
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: certificate signing failed: %w", err) }
	leaf, err := x509.ParseCertificate(der)
	if err != nil { return IssuedCertificate{}, errors.New("nodeenrollment: issuer returned malformed certificate") }
	gotNodeID, err := nodeca.NodeIDFromCertificate(leaf)
	if err != nil || gotNodeID != nodeID { return IssuedCertificate{}, errors.New("nodeenrollment: issuer returned mismatched node identity") }
	roots := x509.NewCertPool()
	roots.AddCert(s.ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots:roots, CurrentTime:s.now(), KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return IssuedCertificate{}, fmt.Errorf("nodeenrollment: issued certificate failed CA verification: %w", err)
	}
	certID, err := newUUID()
	if err != nil { return IssuedCertificate{}, err }
	issuanceID, err := newUUID()
	if err != nil { return IssuedCertificate{}, err }
	fingerprint := sha256.Sum256(der)
	fingerprintHex := hex.EncodeToString(fingerprint[:])
	serial := strings.ToLower(leaf.SerialNumber.Text(16))
	now := s.now().UTC()

	var issuerActive bool
	caFingerprint := sha256.Sum256(s.ca.Raw)
	caFingerprintHex := hex.EncodeToString(caFingerprint[:])
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM nova_control.node_certificate_issuers
		WHERE issuer_id=$1::uuid AND lower(certificate_sha256)=lower($2)
		  AND status='active' AND not_before <= CURRENT_TIMESTAMP AND not_after > CURRENT_TIMESTAMP)`,
		s.issuerID, caFingerprintHex).Scan(&issuerActive)
	if err != nil || !issuerActive { return IssuedCertificate{}, errors.New("nodeenrollment: configured certificate issuer is not active or fingerprint mismatched") }
	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_certificates
		(certificate_id, node_id, issuer_id, serial_number, sha256_fingerprint, status,
		 not_before, not_after, issued_at, activated_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, 'active', $6, $7, $8, $8)`,
		certID, nodeID, s.issuerID, serial, fingerprintHex, leaf.NotBefore, leaf.NotAfter, now)
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: persist certificate: %w", err) }
	activation, err := tx.ExecContext(ctx, `UPDATE nova_control.nodes
		SET state='active', activated_at=$2, updated_at=$2
		WHERE node_id=$1::uuid AND state='pending'`, nodeID, now)
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: activate node: %w", err) }
	if changed, rowsErr := activation.RowsAffected(); rowsErr != nil || changed != 1 {
		return IssuedCertificate{}, errors.New("nodeenrollment: node activation did not affect exactly one pending node")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_enrollment_issuances
		(issuance_id, idempotency_key, token_id, node_id, organization_id,
		 certificate_id, certificate_sha256, certificate_der, csr_sha256, serial_number, status, activated_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid,
		 $6::uuid, $7, $8, $9, $10, 'activated', $11)`,
		issuanceID, idempotencyKey, tokenID, nodeID, organizationID, certID, fingerprintHex, der, hex.EncodeToString(csrHash[:]), serial, now)
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: persist issuance: %w", err) }
	_, err = tx.ExecContext(ctx, `INSERT INTO nova_control.node_registry_audit
		(node_id, organization_id, action, certificate_id, actor_id, correlation_id, details)
		VALUES ($1::uuid, $2::uuid, 'enrollment_succeeded', $3::uuid, $4, $5, $6::jsonb)`,
		nodeID, organizationID, certID, actorID, correlationID,
		fmt.Sprintf(`{"certificate_sha256":"%s"}`, fingerprintHex))
	if err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: append issuance audit: %w", err) }
	if err := tx.Commit(); err != nil { return IssuedCertificate{}, fmt.Errorf("nodeenrollment: commit issuance: %w", err) }
	return IssuedCertificate{NodeID:nodeID, OrganizationID:organizationID, CertificateID:certID,
		CertificateDER:append([]byte(nil), der...), SerialNumber:serial, FingerprintSHA256:fingerprintHex,
		NotBefore:leaf.NotBefore, NotAfter:leaf.NotAfter}, nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil { return "", fmt.Errorf("nodeenrollment: generate UUID: %w", err) }
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
