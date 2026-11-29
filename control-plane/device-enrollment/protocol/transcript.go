// Package enrollment implements the byte-exact NOVA device-enrollment PoP v1 transcript.
package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	// TranscriptVersion is the domain-separation prefix for enrollment PoP v1.
	TranscriptVersion = "NOVA-DEVICE-ENROLLMENT\x00V1\x00"
	maxStringBytes    = 1024
)

var (
	ErrInvalidField = errors.New("invalid enrollment transcript field")
	ErrInvalidKey   = errors.New("invalid enrollment public key")
	ErrInvalidProof = errors.New("invalid enrollment proof")
)

// Purpose identifies the operation bound into a proof.
type Purpose byte

const (
	PurposeInitialEnrollment Purpose = 0x01
)

// Transcript contains server-issued challenge data. The server must populate
// these values from its persisted challenge record, never from a client
// supplied serialized transcript.
type Transcript struct {
	Audience      string
	ChallengeID   [16]byte
	Nonce         [32]byte
	TenantID      string
	DeviceID      string
	KeyID         string
	SPKISHA256    [32]byte
	CSRSHA256     [32]byte
	Purpose       Purpose
	ExpiresAtUnix uint64
}

// MarshalBinary encodes the normative v1 transcript in its specified order.
func (t Transcript) MarshalBinary() ([]byte, error) {
	fields := []struct {
		name  string
		value string
	}{
		{"audience", t.Audience},
		{"tenant_id", t.TenantID},
		{"device_id", t.DeviceID},
		{"key_id", t.KeyID},
	}
	for _, field := range fields {
		if err := validateString(field.name, field.value); err != nil {
			return nil, err
		}
	}
	if t.Purpose != PurposeInitialEnrollment {
		return nil, fmt.Errorf("%w: unsupported purpose", ErrInvalidField)
	}
	if t.ExpiresAtUnix == 0 {
		return nil, fmt.Errorf("%w: zero expiry", ErrInvalidField)
	}

	var out bytes.Buffer
	out.WriteString(TranscriptVersion)
	writeString := func(value string) {
		_ = binary.Write(&out, binary.BigEndian, uint16(len(value)))
		out.WriteString(value)
	}

	writeString(t.Audience)
	out.Write(t.ChallengeID[:])
	out.Write(t.Nonce[:])
	writeString(t.TenantID)
	writeString(t.DeviceID)
	writeString(t.KeyID)
	out.Write(t.SPKISHA256[:])
	out.Write(t.CSRSHA256[:])
	out.WriteByte(byte(t.Purpose))
	_ = binary.Write(&out, binary.BigEndian, t.ExpiresAtUnix)
	return out.Bytes(), nil
}

func validateString(name, value string) error {
	if value == "" || len(value) > maxStringBytes || !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s", ErrInvalidField, name)
	}
	for _, r := range value {
		if r == 0 {
			return fmt.Errorf("%w: %s contains NUL", ErrInvalidField, name)
		}
	}
	return nil
}

// Digest returns SHA-256 over the complete canonical transcript bytes.
func (t Transcript) Digest() ([32]byte, error) {
	encoded, err := t.MarshalBinary()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// VerifyProof verifies an ASN.1 DER ECDSA signature over the transcript digest.
// Only P-256 SPKI keys are accepted by protocol v1.
func VerifyProof(spkiDER []byte, transcript Transcript, signature []byte) error {
	if len(signature) == 0 || len(signature) > 80 {
		return ErrInvalidProof
	}
	parsed, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return fmt.Errorf("%w: parse SPKI: %v", ErrInvalidKey, err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return ErrInvalidKey
	}
	digest, err := transcript.Digest()
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(pub, digest[:], signature) {
		return ErrInvalidProof
	}
	return nil
}
