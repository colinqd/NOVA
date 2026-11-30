package nodelifecycle

import (
	"regexp"
	"testing"
	"time"
)

func TestOverlapBound(t *testing.T) {
	if MaxOverlap != 10*time.Minute { t.Fatalf("unexpected maximum overlap: %s", MaxOverlap) }
	if MaxOverlap <= 0 { t.Fatal("overlap must be positive") }
}

func TestUUIDv4Format(t *testing.T) {
	id, err := newUUID()
	if err != nil { t.Fatal(err) }
	ok, err := regexp.MatchString(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, id)
	if err != nil || !ok { t.Fatalf("invalid UUIDv4 %q", id) }
}

func TestEscapeJSON(t *testing.T) {
	got := escapeJSON("bad\"reason\nnext")
	want := "bad\\\"reason\\nnext"
	if got != want { t.Fatalf("escapeJSON() = %q, want %q", got, want) }
}
