-- INIT-007 testable CA issuance worker lifecycle.
-- Adds leases so a crashed worker's processing job can be reclaimed, and
-- links each issued certificate to its challenge and outbox job.
BEGIN;

ALTER TABLE device_certificate_issuance_jobs
  ADD COLUMN lease_owner TEXT,
  ADD COLUMN lease_expires_at TIMESTAMPTZ,
  ADD COLUMN claimed_at TIMESTAMPTZ,
  ADD COLUMN certificate_id UUID;

ALTER TABLE device_certificates
  ADD COLUMN challenge_id UUID;

-- Jobs left in processing by an earlier prototype have no lease metadata.
-- Return them to the retry queue before enforcing the lease invariant.
UPDATE device_certificate_issuance_jobs
SET status = 'retryable_failed',
    next_attempt_at = clock_timestamp(),
    last_error_code = 'worker_lease_migration_reset',
    updated_at = clock_timestamp()
WHERE status = 'processing';

ALTER TABLE device_certificate_issuance_jobs
  ADD CONSTRAINT device_certificate_issuance_jobs_lease_state_check
  CHECK (
    (status = 'processing'
      AND lease_owner IS NOT NULL
      AND length(lease_owner) BETWEEN 1 AND 128
      AND lease_expires_at IS NOT NULL
      AND claimed_at IS NOT NULL)
    OR
    (status <> 'processing'
      AND lease_owner IS NULL
      AND lease_expires_at IS NULL
      AND claimed_at IS NULL)
  );

ALTER TABLE device_certificate_issuance_jobs
  ADD CONSTRAINT device_certificate_issuance_jobs_certificate_fk
  FOREIGN KEY (certificate_id) REFERENCES device_certificates(id) ON DELETE RESTRICT;

ALTER TABLE device_certificates
  ADD CONSTRAINT device_certificates_challenge_fk
  FOREIGN KEY (challenge_id) REFERENCES device_enrollment_challenges(challenge_id) ON DELETE RESTRICT;

CREATE UNIQUE INDEX device_certificate_issuance_jobs_certificate_unique
  ON device_certificate_issuance_jobs(certificate_id)
  WHERE certificate_id IS NOT NULL;

CREATE UNIQUE INDEX device_certificates_challenge_unique
  ON device_certificates(challenge_id)
  WHERE challenge_id IS NOT NULL;

CREATE INDEX device_certificate_issuance_jobs_expired_lease_idx
  ON device_certificate_issuance_jobs(lease_expires_at, created_at)
  WHERE status = 'processing';

COMMENT ON COLUMN device_certificate_issuance_jobs.lease_expires_at IS
  'Database-clock lease deadline. Expired processing jobs may be reclaimed with FOR UPDATE SKIP LOCKED.';
COMMENT ON COLUMN device_certificates.challenge_id IS
  'The one-time enrollment challenge that authorized this certificate issuance.';
COMMENT ON COLUMN device_certificate_issuance_jobs.certificate_id IS
  'The certificate created by this outbox job; populated atomically with device activation.';

COMMIT;
