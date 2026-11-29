package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/authn"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

var _ authn.PrincipalResolver = (*PostgresStore)(nil)

// ResolvePrincipal maps a verified issuer+subject to a NOVA user and confirms
// that user still has active membership in the path-selected organization.
func (s *PostgresStore) ResolvePrincipal(ctx context.Context, issuer, subject, organizationID string) (service.Principal, error) {
	if len(issuer) == 0 || len(issuer) > 512 || strings.TrimSpace(issuer) != issuer || strings.ContainsRune(issuer, 0) ||
		len(subject) == 0 || len(subject) > 255 || strings.TrimSpace(subject) != subject || strings.ContainsRune(subject, 0) {
		return service.Principal{}, service.ErrEnrollmentRejected
	}
	organizationUUID, err := uuidParam(organizationID)
	if err != nil {
		return service.Principal{}, service.ErrEnrollmentRejected
	}
	var userID, resolvedOrganizationID string
	err = s.pool.QueryRow(ctx, `
SELECT ui.user_id::text, m.organization_id::text
FROM user_identities AS ui
JOIN users AS u ON u.id = ui.user_id
JOIN memberships AS m ON m.user_id = u.id
JOIN organizations AS o ON o.id = m.organization_id
WHERE ui.issuer = $1
  AND ui.subject = $2
  AND ui.status = 'active'
  AND u.status = 'active'
  AND m.organization_id = $3
  AND m.status = 'active'
  AND o.status = 'active'
FOR SHARE OF ui, u, m, o
`, issuer, subject, organizationUUID).Scan(&userID, &resolvedOrganizationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return service.Principal{}, service.ErrEnrollmentRejected
	}
	if err != nil {
		return service.Principal{}, fmt.Errorf("resolve verified OIDC principal: %w", err)
	}
	if _, err := service.ParseID(userID); err != nil {
		return service.Principal{}, service.ErrEnrollmentRejected
	}
	return service.Principal{OrganizationID: resolvedOrganizationID, UserID: userID}, nil
}
