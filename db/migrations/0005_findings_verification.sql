-- Verified findings: proof level (POE), verification status, counter-evidence,
-- confidence rationale and retest linkage on the findings table, plus an
-- append-only verification history.
--
-- verification_status: unverified | verifying | verified | refuted | inconclusive
-- poe_level (proof of exploitation): '' (unassessed) | none | observed | reproduced | exploited
-- confidence_level: '' (unassessed) | low | medium | high
-- retest_finding_id points at the finding produced by a retest of this one
-- (the standalone retest records live in finding_retests; this column is the
-- finding-to-finding linkage the verification record cites).

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS verification_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (verification_status IN ('unverified', 'verifying', 'verified', 'refuted', 'inconclusive')),
    ADD COLUMN IF NOT EXISTS poe_level TEXT NOT NULL DEFAULT ''
        CHECK (poe_level IN ('', 'none', 'observed', 'reproduced', 'exploited')),
    ADD COLUMN IF NOT EXISTS confidence_level TEXT NOT NULL DEFAULT ''
        CHECK (confidence_level IN ('', 'low', 'medium', 'high')),
    ADD COLUMN IF NOT EXISTS confidence_rationale TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS counter_evidence TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS verified_by TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS retest_finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_findings_verification ON findings (verification_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_retest_link ON findings (retest_finding_id) WHERE retest_finding_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS finding_verifications (
    id                  BIGSERIAL PRIMARY KEY,
    finding_id          BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    verification_status TEXT NOT NULL,
    poe_level           TEXT NOT NULL DEFAULT '',
    confidence_level    TEXT NOT NULL DEFAULT '',
    confidence_rationale TEXT NOT NULL DEFAULT '',
    counter_evidence    TEXT NOT NULL DEFAULT '',
    retest_finding_id   BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    actor               TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_finding_verifications_finding ON finding_verifications (finding_id, created_at DESC);
