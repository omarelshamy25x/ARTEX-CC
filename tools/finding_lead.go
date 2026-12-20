package tools

import (
	"context"
	"strings"
)

// findingLead reports whether node is a finding a scanner import created, and
// the finding id it stands for. A lead is a match nobody has reproduced, so it
// is not evidence of anything yet.
func findingLead(node *Node) (bool, int64) {
	if node == nil || node.Kind != KindFinding {
		return false, 0
	}
	if status, _ := node.Payload["status"].(string); status != FindingStatusLead {
		return false, 0
	}
	return true, payloadID(node.Payload["finding_id"])
}

// payloadID reads an id from a node payload, which decodes through JSON and so
// carries numbers as float64.
func payloadID(v any) int64 {
	if n, ok := v.(float64); ok {
		return int64(n)
	}
	return 0
}

// leadFindingBacked reports whether a lead finding has recorded evidence behind
// it: a capture bound to it with role proof or verification, or at least one
// traffic binding with one of those roles. A baseline or supporting binding
// does not count, since neither claims the exchange shows the issue.
func leadFindingBacked(ctx context.Context, store Store, node *Node, findingID int64) (bool, string, error) {
	if findingID <= 0 {
		return false, "the node does not name the finding it stands for", nil
	}
	evidence, err := store.ListFindingEvidence(ctx, findingID)
	if err != nil {
		return false, "", err
	}
	for _, b := range evidence {
		if findingEvidenceRoles[strings.ToLower(strings.TrimSpace(b.Role))] {
			return true, "", nil
		}
	}
	bindings, err := store.ListFindingTraffic(ctx, findingID)
	if err != nil {
		return false, "", err
	}
	for _, b := range bindings {
		switch strings.ToLower(strings.TrimSpace(b.Role)) {
		case "proof", "verification":
			return true, "", nil
		}
	}
	if len(bindings) == 0 && len(evidence) == 0 {
		return false, "nothing is bound to it; reproduce the match through the recording proxy and bind that exchange with bind_finding_traffic using role proof or verification, or run the reproduction with capture_command_output and bind its output with bind_finding_evidence, or dismiss_finding it as a false positive", nil
	}
	return false, "the traffic bound to it is only baseline or supporting; bind the exchange that demonstrates the issue with bind_finding_traffic using role proof or verification, or run the reproduction with capture_command_output and bind its output with bind_finding_evidence, or dismiss_finding it as a false positive", nil
}
