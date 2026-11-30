package nodeenrollment

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"testing"
)

func TestHMACSHA256HasherRequiresIndependentSecret(t *testing.T) {
	if _, err := NewHMACSHA256Hasher([]byte("too-short")); err == nil { t.Fatal("expected short pepper rejection") }
	key := bytes.Repeat([]byte{0x5a}, 32)
	h, err := NewHMACSHA256Hasher(key)
	if err != nil { t.Fatal(err) }
	token := bytes.Repeat([]byte{0xa5}, TokenBytes)
	a, b := h.Digest(token), h.Digest(token)
	if a != b { t.Fatal("digest must be deterministic") }
	other := h.Digest(append([]byte(nil), token[:TokenBytes-1]...))
	if a == other { t.Fatal("different tokens must have different digests") }
}

func TestTokenEncodingIs256BitURLSafe(t *testing.T) {
	raw := bytes.Repeat([]byte{0xff}, TokenBytes)
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	if len(encoded) != 43 { t.Fatalf("unexpected token length: %d", len(encoded)) }
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || !bytes.Equal(decoded, raw) { t.Fatal("token encoding did not round-trip") }
}

func TestNewUUIDProducesRFC4122Version4(t *testing.T) {
	id, err := newUUID()
	if err != nil { t.Fatal(err) }
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("invalid UUIDv4: %s", id)
	}
}

func TestEnrollmentTokenTTLBound(t *testing.T) {
	if MaxTokenTTL != 15*60*1e9 { t.Fatalf("unexpected max TTL: %s", MaxTokenTTL) }
}
