-- INIT-007 device enrollment schema.
-- Additive migration: preserves the existing devices table and its public_key
-- column as a compatibility projection of the currently active device key.
BEGIN;

ALTER TABLE devices
  DROP CONSTRAINT IF EXISTS devices_status_check;
ALTER TABLE devices
  ADD CONSTRAINT devices_status_check
  CHECK (status IN ('pending', 'active', 'suspended', 'revoked', 'lost'));

ALTER TABLE devices
  ADD CONSTRAINT devices_id_organization_id_key UNIQUE (id, organization_id);

CREATE TABLE device_keys (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL,
  organization_id UUID NOT NULL,
  spki_der BYTEA NOT NULL,
  spki_sha256 BYTEA NOT NULL CHECK (octet_length(spki_sha256) = 32),
  algorithm TEXT NOT NULL CHECK (algorithm = 'ecdsa-p256-sha256'),
  assurance_level TEXT NOT NULL DEFAULT 'unknown'
    CHECK (assurance_level IN ('software', 'os_keystore', 'hardware_backed', 'unknown')),
  attestation_ref TEXT,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'active', 'retiring', 'revoked', 'expired')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  activated_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  FOREIGN KEY (device_id, organization_id)
    REFERENCES devices(id, organization_id) ON DELETE CASCADE,
  UNIQUE (id, device_id, organization_id),
  UNIQUE (organization_id, spki_sha256)
);

CREATE UNIQUE INDEX device_keys_one_active_per_device
  ON device_keys(device_id) WHERE status = 'active';
CREATE INDEX device_keys_device_history_idx
  ON device_keys(organization_id, device_id, created_at DESC);

CREATE TABLE device_enrollment_challenges (
  challenge_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL,
  user_id UUID NOT NULL,
  device_id UUID NOT NULL,
  key_id UUID NOT NULL,
  audience TEXT NOT NULL CHECK (length(audience) BETWEEN 1 AND 255),
  nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 32),
  spki_sha256 BYTEA NOT NULL CHECK (octet_length(spki_sha256) = 32),
  csr_sha256 BYTEA NOT NULL CHECK (octet_length(csr_sha256) = 32),
  purpose SMALLINT NOT NULL CHECK (purpose = 1),
  idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, user_id)
    REFERENCES memberships(organization_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (device_id, organization_id)
    REFERENCES devices(id, organization_id) ON DELETE CASCADE,
  FOREIGN KEY (key_id, device_id, organization_id)
    REFERENCES device_keys(id, device_id, organization_id) ON DELETE CASCADE,
  UNIQUE (organization_id, user_id, idempotency_key),
  CHECK (expires_at > created_at),
  CHECK (consumed_at IS NULL OR consumed_at >= created_at)
);

CREATE INDEX device_enrollment_challenges_expiry_idx
  ON device_enrollment_challenges(expires_at) WHERE consumed_at IS NULL;
CREATE INDEX device_enrollment_challenges_device_idx
  ON device_enrollment_challenges(organization_id, device_id, created_at DESC);

CREATE TABLE device_certificate_issuance_jobs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  challenge_id UUID NOT NULL UNIQUE
    REFERENCES device_enrollment_challenges(challenge_id) ON DELETE RESTRICT,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'processing', 'issued', 'retryable_failed', 'terminal_failed')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX device_certificate_issuance_jobs_ready_idx
  ON device_certificate_issuance_jobs(next_attempt_at, created_at)
  WHERE status IN ('pending', 'retryable_failed');

CREATE TABLE device_certificates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id UUID NOT NULL,
  key_id UUID NOT NULL,
  organization_id UUID NOT NULL,
  issuer_id TEXT NOT NULL CHECK (length(issuer_id) BETWEEN 1 AND 128),
  serial_number NUMERIC(48, 0) NOT NULL CHECK (serial_number > 0),
  certificate_der BYTEA NOT NULL,
  profile_version TEXT NOT NULL,
  not_before TIMESTAMPTZ NOT NULL,
  not_after TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'retiring', 'revoked', 'expired')),
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (key_id, device_id, organization_id)
    REFERENCES device_keys(id, device_id, organization_id) ON DELETE RESTRICT,
  UNIQUE (issuer_id, serial_number),
  CHECK (not_after > not_before),
  CHECK (revoked_at IS NULL OR status = 'revoked')
);

CREATE INDEX device_certificates_device_idx
  ON device_certificates(organization_id, device_id, created_at DESC);
CREATE INDEX device_certificates_expiry_idx
  ON device_certificates(not_after) WHERE status IN ('active', 'retiring');

CREATE TABLE organization_device_event_counters (
  organization_id UUID PRIMARY KEY
    REFERENCES organizations(id) ON DELETE CASCADE,
  last_sequence BIGINT NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE device_state_events (
  event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL,
  device_id UUID NOT NULL,
  sequence BIGINT NOT NULL CHECK (sequence > 0),
  actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL
    CHECK (action IN ('enrollment_accepted', 'enrollment_rejected', 'key_activated',
      'key_rotated', 'certificate_issued', 'certificate_revoked',
      'device_suspended', 'device_reactivated', 'device_revoked')),
  reason_code TEXT NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 128),
  request_id TEXT NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (device_id, organization_id)
    REFERENCES devices(id, organization_id) ON DELETE CASCADE,
  UNIQUE (organization_id, sequence)
);

CREATE INDEX device_state_events_device_idx
  ON device_state_events(organization_id, device_id, sequence DESC);

CREATE TABLE node_revocation_cursors (
  node_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  last_sequence BIGINT NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
  last_applied_at TIMESTAMPTZ,
  snapshot_version BIGINT NOT NULL DEFAULT 0 CHECK (snapshot_version >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, organization_id)
);

-- The baseline migration explicitly defers RLS until non-owner runtime roles
-- and trusted tenant-context plumbing are provisioned. Do not expose these
-- tables to application or node roles before those policies are installed.
COMMENT ON TABLE device_enrollment_challenges IS
  'One-time PoP challenges. Store the exact 32-byte public challenge nonce needed to reconstruct the signed transcript; never log it.';
COMMENT ON TABLE device_certificate_issuance_jobs IS
  'Transactional outbox for idempotent CA issuance; challenge consumption and job creation must be atomic.';
COMMENT ON TABLE organization_device_event_counters IS
  'Per-organization event sequence allocator; update with UPDATE ... RETURNING inside the event transaction.';
COMMENT ON COLUMN devices.public_key IS
  'Legacy compatibility projection of the current active SPKI; device_keys is the canonical key history.';

COMMIT;
