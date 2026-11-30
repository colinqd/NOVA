// Package nodeauthpostgres provides a database/sql-backed node certificate
// authorization resolver. It intentionally exposes no node-facing write API.
package nodeauthpostgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/colinqd/NOVA/control-plane/nodeauth"
)

const authorizeCertificateSQL = `
SELECT n.node_id::text, n.organization_id::text, n.state,
       c.serial_number, c.sha256_fingerprint
FROM nova_control.nodes AS n
JOIN nova_control.node_certificates AS c ON c.node_id = n.node_id
JOIN nova_control.node_certificate_issuers AS i ON i.issuer_id = c.issuer_id
WHERE n.node_id = $1::uuid
  AND lower(c.serial_number) = lower($2)
  AND lower(c.sha256_fingerprint) = lower($3)
  AND n.state = 'active'
  AND c.status IN ('active', 'retiring')
  AND c.not_before <= CURRENT_TIMESTAMP
  AND c.not_after > CURRENT_TIMESTAMP
  AND i.status IN ('active', 'retiring')
  AND i.not_before <= CURRENT_TIMESTAMP
  AND i.not_after > CURRENT_TIMESTAMP
  AND (c.status <> 'retiring' OR c.overlap_until > CURRENT_TIMESTAMP)
LIMIT 1
`

type rowScanner interface { Scan(dest ...any) error }
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) rowScanner
}

type Resolver struct { db queryRower }

func New(db queryRower) (*Resolver, error) {
	if db == nil { return nil, errors.New("nodeauthpostgres: database is required") }
	return &Resolver{db: db}, nil
}

// AuthorizeCertificate authorizes only the exact currently valid registered
// certificate. Database errors and missing rows fail closed.
func (r *Resolver) AuthorizeCertificate(ctx context.Context, nodeID, serial, fingerprintSHA256 string) (nodeauth.NodeRecord, error) {
	if r == nil || r.db == nil { return nodeauth.NodeRecord{}, errors.New("nodeauthpostgres: resolver is not configured") }
	if nodeID == "" || serial == "" || fingerprintSHA256 == "" {
		return nodeauth.NodeRecord{}, errors.New("nodeauthpostgres: node ID, serial and fingerprint are required")
	}
	var record nodeauth.NodeRecord
	err := r.db.QueryRowContext(ctx, authorizeCertificateSQL, nodeID, serial, fingerprintSHA256).Scan(
		&record.NodeID, &record.OrganizationID, &record.State,
		&record.CertificateSerial, &record.CertificateSHA256,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) { return nodeauth.NodeRecord{}, ErrNotAuthorized }
		return nodeauth.NodeRecord{}, fmt.Errorf("nodeauthpostgres: authorize node certificate: %w", err)
	}
	return record, nil
}

var ErrNotAuthorized = errors.New("nodeauthpostgres: node or certificate is not authorized")
