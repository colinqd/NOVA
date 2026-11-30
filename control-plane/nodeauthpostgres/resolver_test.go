package nodeauthpostgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/colinqd/NOVA/control-plane/nodeauth"
)

type fakeRow struct { values []any; err error }
func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil { return r.err }
	if len(dest) != len(r.values) { return errors.New("unexpected scan arity") }
	for i := range dest {
		p, ok := dest[i].(*string); if !ok { return errors.New("unsupported destination") }
		v, ok := r.values[i].(string); if !ok { return errors.New("unexpected value type") }
		*p = v
	}
	return nil
}
type fakeDB struct { row fakeRow; query string; args []any; called bool }
func (f *fakeDB) QueryRowContext(_ context.Context, query string, args ...any) rowScanner {
	f.called = true; f.query = query; f.args = append([]any(nil), args...); return f.row
}

func TestResolverReturnsTenantFromRegistry(t *testing.T) {
	db := &fakeDB{row:fakeRow{values:[]any{
		"01234567-89ab-cdef-0123-456789abcdef",
		"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		nodeauth.NodeStateActive, "2a", strings.Repeat("a",64),
	}}}
	resolver, err := New(db); if err != nil { t.Fatal(err) }
	got, err := resolver.AuthorizeCertificate(context.Background(),
		"01234567-89ab-cdef-0123-456789abcdef", "2a", strings.Repeat("a",64))
	if err != nil { t.Fatal(err) }
	if got.OrganizationID != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" || got.State != nodeauth.NodeStateActive { t.Fatalf("unexpected record: %+v",got) }
	if !db.called || len(db.args)!=3 { t.Fatalf("query args: %+v",db.args) }
	if !strings.Contains(db.query,"c.sha256_fingerprint") || !strings.Contains(db.query,"c.overlap_until > CURRENT_TIMESTAMP") || !strings.Contains(db.query,"n.state = 'active'") || !strings.Contains(db.query,"i.status IN ('active', 'retiring')") { t.Fatal("query omits authorization predicates") }
}
func TestResolverFailsClosedForUnknownOrRevokedCertificate(t *testing.T) {
	resolver, _ := New(&fakeDB{row:fakeRow{err:sql.ErrNoRows}})
	_, err := resolver.AuthorizeCertificate(context.Background(),"node","1","fp")
	if !errors.Is(err,ErrNotAuthorized) { t.Fatalf("got %v",err) }
}
func TestResolverPropagatesDatabaseFailure(t *testing.T) {
	dbErr := errors.New("database unavailable")
	resolver, _ := New(&fakeDB{row:fakeRow{err:dbErr}})
	_, err := resolver.AuthorizeCertificate(context.Background(),"node","1","fp")
	if !errors.Is(err,dbErr) { t.Fatalf("got %v",err) }
}
func TestResolverRejectsIncompleteIdentityBeforeQuery(t *testing.T) {
	db := &fakeDB{}; resolver, _ := New(db)
	_, err := resolver.AuthorizeCertificate(context.Background(),"","1","fp")
	if err == nil || db.called { t.Fatal("expected validation failure before query") }
}
func TestNewRequiresDatabase(t *testing.T) {
	if _, err := New(nil); err == nil { t.Fatal("expected nil database rejection") }
}
