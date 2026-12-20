-- One capture backs one finding. The bindings table first made
-- (finding_id, evidence_id) unique, which let the same captured output back
-- two findings, so bind_finding_evidence read the table before it inserted and
-- two calls running at once both passed the read. A database that predates
-- this may already hold one capture under two findings, so keep the earliest
-- binding of each capture and drop the rest before the constraint moves to
-- the evidence id alone.
DELETE FROM finding_evidence_bindings b
 USING finding_evidence_bindings earlier
 WHERE b.evidence_id = earlier.evidence_id
   AND earlier.id < b.id;

ALTER TABLE finding_evidence_bindings
    DROP CONSTRAINT IF EXISTS finding_evidence_bindings_finding_id_evidence_id_key;

ALTER TABLE finding_evidence_bindings
    DROP CONSTRAINT IF EXISTS finding_evidence_bindings_evidence_id_key;

ALTER TABLE finding_evidence_bindings
    ADD CONSTRAINT finding_evidence_bindings_evidence_id_key UNIQUE (evidence_id);
