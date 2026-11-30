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
SELECT user_id::text, organization_id::text
FROM public.nova_resolve_oidc_principal($1, $2, $3)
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
