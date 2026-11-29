package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"
)

func testTranscript() Transcript {
	var t Transcript
	t.Audience = "https://control.example.test"
	t.TenantID = "tenant_01"
	t.DeviceID = "device_01"
	t.KeyID = "key_01"
	t.Purpose = PurposeInitialEnrollment
	t.ExpiresAtUnixMS = 1_800_000_000_123
	for i := range t.ChallengeID {
		t.ChallengeID[i] = byte(i)
	}
	for i := range t.Nonce {
		t.Nonce[i] = byte(0x20 + i)
	}
	for i := range t.SPKISHA256 {
		t.SPKISHA256[i] = byte(0x40 + i)
	}
	for i := range t.CSRSHA256 {
		t.CSRSHA256[i] = byte(0x60 + i)
	}
	return t
}

func TestMarshalBinaryDeterministic(t *testing.T) {
	got, err := testTranscript().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	again, err := testTranscript().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(again) {
		t.Fatal("encoding is not deterministic")
	}
	if string(got[:len(TranscriptVersion)]) != TranscriptVersion {
		t.Fatal("domain prefix mismatch")
	}
	wantLen := len(TranscriptVersion) + 2 + len("https://control.example.test") +
		16 + 32 + 2 + len("tenant_01") + 2 + len("device_01") +
		2 + len("key_01") + 32 + 32 + 1 + 8
	if len(got) != wantLen {
		t.Fatalf("unexpected transcript length: got %d, want %d", len(got), wantLen)
	}
}

func TestDigestGolden(t *testing.T) {
	digest, err := testTranscript().Digest()
	if err != nil {
		t.Fatal(err)
	}
	const want = "e8c278ac3de3925130b6e01d7e0cde79042250e775f2d0f395a16a461e37366a"
	if hex.EncodeToString(digest[:]) != want {
		t.Fatalf("digest mismatch: got %x", digest)
	}
}

func TestVerifyProofAndTampering(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	transcript := testTranscript()
	digest, err := transcript.Digest()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(spki, transcript, signature); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}

	transcript.TenantID = "tenant_other"
	if err := VerifyProof(spki, transcript, signature); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("tampered transcript: want ErrInvalidProof, got %v", err)
	}
}

func TestVerifyProofRejectsNonP256Key(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(spki, testTranscript(), []byte{1}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("want ErrInvalidKey, got %v", err)
	}
}

func TestMarshalRejectsInvalidFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Transcript)
	}{
		{"empty audience", func(v *Transcript) { v.Audience = "" }},
		{"oversize ID", func(v *Transcript) { v.DeviceID = "a" + string(make([]byte, maxIdentifierSize)) }},
		{"NUL in ID", func(v *Transcript) { v.KeyID = "key\x00id" }},
		{"unknown purpose", func(v *Transcript) { v.Purpose = 0x02 }},
		{"zero expiry", func(v *Transcript) { v.ExpiresAtUnixMS = 0 }},
		{"invalid UTF-8 audience", func(v *Transcript) { v.Audience = string([]byte{0xff}) }},
		{"invalid UTF-8 audience", func(v *Transcript) { v.Audience = string([]byte{0xff}) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := testTranscript()
			tc.mutate(&v)
			if _, err := v.MarshalBinary(); err == nil {
				t.Fatal("expected invalid field error")
			}
		})
	}
}
