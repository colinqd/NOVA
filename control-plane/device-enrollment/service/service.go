// Package service implements the device enrollment challenge and proof flow.
// Persistence and CA issuance are injected through narrow interfaces.
package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	protocol "github.com/colinqd/NOVA/control-plane/device-enrollment/protocol"
)

const (
	DefaultChallengeTTL = 5 * time.Minute
	MaxCSRBytes         = 16 * 1024
)

var (
	ErrInvalidRequest      = errors.New("invalid enrollment request")
	ErrEnrollmentRejected  = errors.New("enrollment rejected")
	ErrIdempotencyConflict = errors.New("idempotency key reused with different enrollment data")
)

// ID is a UUID encoded in RFC 4122 network byte order.
type ID [16]byte

func newID() (ID, error) {
	var id ID
	if _, err := rand.Read(id[:]); err != nil {
		return ID{}, err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return id, nil
}

// ParseID accepts canonical UUID text and returns its 16 network-order bytes.
func ParseID(value string) (ID, error) {
	var id ID
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' || value != strings.ToLower(value) {
		return id, ErrInvalidRequest
	}
	raw := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != len(id) {
		return id, ErrInvalidRequest
	}
	copy(id[:], decoded)
	return id, nil
}

func (id ID) String() string {
	raw := hex.EncodeToString(id[:])
	return raw[0:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:32]
}

// Principal is created by trusted OIDC authentication and tenant-membership
// middleware. Never populate it from client-controlled headers or request JSON.
type Principal struct {
	OrganizationID string
	UserID         string
}

// Challenge is the persisted, server-authoritative challenge record.
// Nonce is public challenge material; it is stored so the server can rebuild
// the exact transcript, and must never be written to application logs.
type Challenge struct {
	ID              ID
	Audience        string
	OrganizationID  string
	UserID          string
	Platform        string
	DeviceID        string
	KeyID           string
	Nonce           [32]byte
	SPKIDER         []byte
	SPKIHash        [32]byte
	CSRHash         [32]byte
	Purpose         protocol.Purpose
	ExpiresAtUnixMS uint64
}

// Store.CreateChallenge must atomically create the pending device, key-history
// row and challenge. For a repeated idempotency key, it must return the
// original challenge only if it is still unexpired and unused, and principal,
// SPKI and CSR hashes match; otherwise
// return ErrIdempotencyConflict.
//
// Store.ConsumeAndEnqueue must atomically:
//   - compare the owner and SPKI/CSR hashes,
//   - consume only an unconsumed, unexpired challenge,
//   - insert exactly one issuance-outbox job,
//   - allocate the organization event sequence and insert its event.
//
// The database must evaluate expiry using its own clock (clock_timestamp()).
// A transaction that consumes a challenge without inserting the outbox job is
// forbidden. The CA call itself must happen later, outside this transaction.
type Store interface {
	CreateChallenge(ctx context.Context, challenge Challenge, idempotencyKey string) (Challenge, error)
	GetChallenge(ctx context.Context, principal Principal, challengeID ID) (Challenge, error)
	ConsumeAndEnqueue(ctx context.Context, challengeID ID, principal Principal, spkiHash, csrHash [32]byte, jobID ID) error
}

type Service struct {
	store    Store
	audience string
	ttl      time.Duration
	clock    func() time.Time
}

func New(store Store, audience string, ttl time.Duration) (*Service, error) {
	if store == nil || audience == "" {
		return nil, ErrInvalidRequest
	}
	if ttl <= 0 {
		ttl = DefaultChallengeTTL
	}
	if ttl > DefaultChallengeTTL {
		return nil, fmt.Errorf("%w: challenge TTL exceeds five minutes", ErrInvalidRequest)
	}
	return &Service{store: store, audience: audience, ttl: ttl, clock: time.Now}, nil
}

// ChallengeResponse contains the exact canonical transcript the device signs.
// The client should hash Transcript with SHA-256 and sign that digest using
// ECDSA P-256. The server independently reconstructs it from Store data.
type ChallengeResponse struct {
	ChallengeID     string
	DeviceID        string
	KeyID           string
	Nonce           [32]byte
	ExpiresAtUnixMS uint64
	Transcript      []byte
}

// CreateChallenge validates a signed P-256 CSR, allocates server-generated
// device/key/challenge IDs and persists a single-use challenge.
func (s *Service) CreateChallenge(ctx context.Context, principal Principal, platform string, csrDER []byte, idempotencyKey string) (ChallengeResponse, error) {
	if !validPrincipal(principal) || !validPlatform(platform) || len(idempotencyKey) == 0 || len(idempotencyKey) > 128 || len(csrDER) == 0 || len(csrDER) > MaxCSRBytes {
		return ChallengeResponse{}, ErrInvalidRequest
	}

	_, spkiDER, err := parseP256CSR(csrDER)
	if err != nil {
		return ChallengeResponse{}, ErrInvalidRequest
	}
	deviceID, err := newID()
	if err != nil {
		return ChallengeResponse{}, err
	}
	keyID, err := newID()
	if err != nil {
		return ChallengeResponse{}, err
	}
	challengeID, err := newID()
	if err != nil {
		return ChallengeResponse{}, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ChallengeResponse{}, err
	}

	now := s.now().UTC().Truncate(time.Millisecond)
	expiresAt := now.Add(s.ttl).Truncate(time.Millisecond)
	if !expiresAt.After(now) {
		return ChallengeResponse{}, ErrInvalidRequest
	}
	spkiHash := sha256.Sum256(spkiDER)
	csrHash := sha256.Sum256(csrDER)
	challenge := Challenge{
		ID: challengeID, Audience: s.audience,
		OrganizationID: principal.OrganizationID, UserID: principal.UserID,
		Platform: platform,
		DeviceID: deviceID.String(), KeyID: keyID.String(),
		Nonce: nonce, SPKIDER: append([]byte(nil), spkiDER...),
		SPKIHash: spkiHash, CSRHash: csrHash,
		Purpose:         protocol.PurposeInitialEnrollment,
		ExpiresAtUnixMS: uint64(expiresAt.UnixMilli()),
	}
	transcript, err := buildTranscript(challenge)
	if err != nil {
		return ChallengeResponse{}, ErrInvalidRequest
	}
	if _, err := transcript.MarshalBinary(); err != nil {
		return ChallengeResponse{}, ErrInvalidRequest
	}

	stored, err := s.store.CreateChallenge(ctx, challenge, idempotencyKey)
	if err != nil {
		return ChallengeResponse{}, err
	}
	if !sameChallengeBinding(stored, principal, platform, s.audience, spkiDER, spkiHash, csrHash) || stored.ExpiresAtUnixMS <= uint64(now.UnixMilli()) {
		return ChallengeResponse{}, ErrEnrollmentRejected
	}
	storedTranscript, err := buildTranscript(stored)
	if err != nil {
		return ChallengeResponse{}, ErrEnrollmentRejected
	}
	encoded, err := storedTranscript.MarshalBinary()
	if err != nil {
		return ChallengeResponse{}, ErrEnrollmentRejected
	}
	return ChallengeResponse{
		ChallengeID:     stored.ID.String(),
		DeviceID:        stored.DeviceID,
		KeyID:           stored.KeyID,
		Nonce:           stored.Nonce,
		ExpiresAtUnixMS: stored.ExpiresAtUnixMS,
		Transcript:      encoded,
	}, nil
}

// CompleteEnrollment verifies CSR integrity and proof-of-possession, then
// asks Store to atomically consume the challenge and enqueue certificate
// issuance. It never calls the CA synchronously.
func (s *Service) CompleteEnrollment(ctx context.Context, principal Principal, challengeID string, csrDER, signature []byte) (string, error) {
	id, err := ParseID(challengeID)
	if err != nil || !validPrincipal(principal) || len(csrDER) == 0 || len(csrDER) > MaxCSRBytes {
		return "", ErrEnrollmentRejected
	}
	challenge, err := s.store.GetChallenge(ctx, principal, id)
	if err != nil || challenge.ID != id || !sameOwner(challenge, principal) {
		return "", ErrEnrollmentRejected
	}
	if challenge.Audience != s.audience || challenge.Purpose != protocol.PurposeInitialEnrollment || challenge.Nonce == ([32]byte{}) || challenge.ExpiresAtUnixMS <= uint64(s.now().UTC().UnixMilli()) {
		return "", ErrEnrollmentRejected
	}

	csr, spkiDER, err := parseP256CSR(csrDER)
	if err != nil || !bytes.Equal(csr.RawSubjectPublicKeyInfo, challenge.SPKIDER) {
		return "", ErrEnrollmentRejected
	}
	csrHash := sha256.Sum256(csrDER)
	spkiHash := sha256.Sum256(spkiDER)
	if subtle.ConstantTimeCompare(csrHash[:], challenge.CSRHash[:]) != 1 ||
		subtle.ConstantTimeCompare(spkiHash[:], challenge.SPKIHash[:]) != 1 {
		return "", ErrEnrollmentRejected
	}

	transcript, err := buildTranscript(challenge)
	if err != nil || protocol.VerifyProof(challenge.SPKIDER, transcript, signature) != nil {
		return "", ErrEnrollmentRejected
	}
	jobID, err := newID()
	if err != nil {
		return "", err
	}
	if err := s.store.ConsumeAndEnqueue(ctx, id, principal, spkiHash, csrHash, jobID); err != nil {
		return "", ErrEnrollmentRejected
	}
	return jobID.String(), nil
}

func (s *Service) now() time.Time {
	if s.clock == nil {
		return time.Now()
	}
	return s.clock()
}

func validPlatform(platform string) bool {
	switch platform {
	case "android", "ios", "windows", "macos", "linux":
		return true
	default:
		return false
	}
}

func validPrincipal(principal Principal) bool {
	_, orgErr := ParseID(principal.OrganizationID)
	_, userErr := ParseID(principal.UserID)
	return orgErr == nil && userErr == nil
}

func sameOwner(challenge Challenge, principal Principal) bool {
	return challenge.OrganizationID == principal.OrganizationID && challenge.UserID == principal.UserID
}

func sameChallengeBinding(challenge Challenge, principal Principal, platform, audience string, spkiDER []byte, spkiHash, csrHash [32]byte) bool {
	_, deviceErr := ParseID(challenge.DeviceID)
	_, keyErr := ParseID(challenge.KeyID)
	return challenge.ID != (ID{}) && sameOwner(challenge, principal) && challenge.Platform == platform && challenge.Audience == audience &&
		challenge.Purpose == protocol.PurposeInitialEnrollment && challenge.Nonce != ([32]byte{}) &&
		deviceErr == nil && keyErr == nil && bytes.Equal(challenge.SPKIDER, spkiDER) &&
		subtle.ConstantTimeCompare(challenge.SPKIHash[:], spkiHash[:]) == 1 &&
		subtle.ConstantTimeCompare(challenge.CSRHash[:], csrHash[:]) == 1
}

func parseP256CSR(csrDER []byte) (*x509.CertificateRequest, []byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, err
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, ErrInvalidRequest
	}
	spkiDER := append([]byte(nil), csr.RawSubjectPublicKeyInfo...)
	return csr, spkiDER, nil
}

func buildTranscript(challenge Challenge) (protocol.Transcript, error) {
	challengeID, err := protocolChallengeID(challenge.ID)
	if err != nil {
		return protocol.Transcript{}, err
	}
	tenantID, err := ParseID(challenge.OrganizationID)
	if err != nil {
		return protocol.Transcript{}, err
	}
	deviceID, err := ParseID(challenge.DeviceID)
	if err != nil {
		return protocol.Transcript{}, err
	}
	keyID, err := ParseID(challenge.KeyID)
	if err != nil {
		return protocol.Transcript{}, err
	}
	var spkiHash, csrHash [32]byte
	copy(spkiHash[:], challenge.SPKIHash[:])
	copy(csrHash[:], challenge.CSRHash[:])
	return protocol.Transcript{
		Audience:        challenge.Audience,
		ChallengeID:     challengeID,
		Nonce:           challenge.Nonce,
		TenantID:        tenantID.String(),
		DeviceID:        deviceID.String(),
		KeyID:           keyID.String(),
		SPKISHA256:      spkiHash,
		CSRSHA256:       csrHash,
		Purpose:         challenge.Purpose,
		ExpiresAtUnixMS: challenge.ExpiresAtUnixMS,
	}, nil
}

func protocolChallengeID(id ID) ([16]byte, error) {
	if id == (ID{}) {
		return [16]byte{}, ErrInvalidRequest
	}
	return [16]byte(id), nil
}
