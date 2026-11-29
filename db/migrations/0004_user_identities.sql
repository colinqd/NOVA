-- INIT-007: bind verified external OIDC identities to NOVA users.
-- This migration does not auto-provision users or link accounts by email.
BEGIN;

CREATE TABLE user_identities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  issuer TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512 AND issuer = btrim(issuer)),
  subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 255 AND subject = btrim(subject)),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'revoked')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  revoked_at TIMESTAMPTZ,
  CONSTRAINT user_identities_revocation_state_check CHECK (
    (status = 'active' AND revoked_at IS NULL)
    OR (status = 'revoked' AND revoked_at IS NOT NULL)
  ),
  CONSTRAINT user_identities_issuer_subject_unique UNIQUE (issuer, subject)
);

CREATE INDEX user_identities_user_id_idx ON user_identities(user_id);

COMMENT ON TABLE user_identities IS
  'Explicit OIDC issuer+subject to NOVA user mapping. Never auto-link by email; tenant membership is checked separately for every request.';
COMMENT ON COLUMN user_identities.issuer IS
  'Exact OIDC issuer identifier from the verified token; normalized only by the configured issuer verifier.';
COMMENT ON COLUMN user_identities.subject IS
  'Exact OIDC sub claim from the verified token.';

COMMIT;
