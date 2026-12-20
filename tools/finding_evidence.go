package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

// FindingEvidenceKey is the finding payload key bind_finding_evidence sets to
// the capture_command_output evidence bound as the finding's proof, and
// FindingEvidenceRoleKey the role it was bound with. Only the server writes
// them: report_finding builds its payload from named fields, and an imported
// finding has them dropped, so a lead cannot arrive already proved.
const (
	FindingEvidenceKey     = "verified_evidence_id"
	FindingEvidenceRoleKey = "verified_evidence_role"
)

// findingEvidenceRoles are the roles that back a finding. A baseline or a
// supporting capture does not, since neither claims the output shows the
// issue.
var findingEvidenceRoles = map[string]bool{"proof": true, "verification": true}

func makeBindFindingEvidence(es *evidence.Store, store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "bind_finding_evidence",
		Category: CategoryEvidence,
		Description: "Bind captured command output to a finding as its proof, for sessions the recording proxy does not cover. " +
			"Run the command with capture_command_output, then call this with the finding node id and the evidence_id it returned. " +
			"It records that the output was captured and bound to the finding; it does not judge whether the output shows the issue, which is yours to check. " +
			"It refuses an evidence id that is not a capture recorded in this engagement, and a file that changed after capture. " +
			"Use role proof for the capture that demonstrates the issue, or verification for a repeat; baseline and supporting do not count. " +
			"A lead finding from scanner output proves a goal only once a proof or verification binding exists, by this tool or by bind_finding_traffic.",
		Schema: obj(map[string]any{
			"finding_id":  intp("finding node id"),
			"evidence_id": str("evidence_id capture_command_output returned for the command whose output backs the finding"),
			"role":        str("proof (default) or verification"),
		}, "finding_id", "evidence_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FindingID  json.RawMessage `json:"finding_id"`
				EvidenceID string          `json:"evidence_id"`
				Role       string          `json:"role"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			findingID := pid(a.FindingID)
			evidenceID := strings.TrimSpace(a.EvidenceID)
			if findingID <= 0 || evidenceID == "" {
				return errResult("finding_id and evidence_id are required"), nil
			}
			role := strings.ToLower(strings.TrimSpace(a.Role))
			if role == "" {
				role = "proof"
			}
			if !findingEvidenceRoles[role] {
				return errResult(fmt.Sprintf("role %q does not back a finding: use proof for the capture that demonstrates the issue, or verification for a repeat; baseline and supporting do not count", role)), nil
			}
			node, err := store.ExplorationNode(ctx, explorationID, findingID)
			if err != nil || node == nil || node.Kind != KindFinding {
				return errResult("finding_id must be a finding node"), nil
			}
			capture, err := store.CommandCapture(ctx, taskID, evidenceID)
			if err != nil {
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			if capture == nil || es == nil {
				return errResult(fmt.Sprintf("evidence %q is not output capture_command_output recorded in this engagement", evidenceID)), nil
			}
			output, err := capturedOutput(ctx, es, capture)
			if err != nil {
				return errResult(fmt.Sprintf("evidence %s: %s", evidenceID, err.Error())), nil
			}
			if strings.TrimSpace(stripANSI(output)) == "" {
				return errResult(fmt.Sprintf("evidence %s holds no output; a capture that printed nothing does not back a finding", evidenceID)), nil
			}
			merge := map[string]any{FindingEvidenceKey: evidenceID, FindingEvidenceRoleKey: role}
			if err := store.UpdateNodeFields(ctx, explorationID, findingID, "", merge); err != nil {
				return errResult("bind_finding_evidence failed: " + err.Error()), nil
			}
			msg := fmt.Sprintf("finding %d is backed by the output of evidence %s (role %s)", findingID, evidenceID, role)
			if lead, _ := findingLead(node); lead {
				msg += "; it came from scanner output, and prove_goal will take it now"
			}
			return textResult(msg), nil
		},
	}
}
