package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// TestBindFindingEvidenceProvesLead walks the capture route end to end: a
// scanner lead is refused until the output of a captured command is bound to
// it, and proves the goal once it is.
func TestBindFindingEvidenceProvesLead(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-evidence")

	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "own the box"}}, false); err != nil {
		t.Fatalf("AddGoals: %v", err)
	}
	_, nodeID, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID:        taskID,
		ExplorationID: expID,
		VulnClass:     "cve-2021-44228",
		Name:          "Log4Shell",
		Severity:      "critical",
		Summary:       "nuclei: Log4Shell",
		Evidence:      "template: cve-2021-44228, host: https://example.com",
		Worker:        "scanner:nuclei",
		Status:        tools.FindingStatusLead,
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}

	reg := tools.NewRegistry()
	tools.RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), s, taskID, expID, tools.ExecConfig{}, nil)
	tools.RegisterExplorationTools(reg, s, expID)
	run := func(name string, in map[string]any) tools.Result {
		t.Helper()
		tool, ok := reg.Lookup(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		r, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	prove := map[string]any{"goal_id": goals[0].ID, "evidence_id": nodeID, "reason": "the scanner matched the template"}

	if r := run("prove_goal", prove); !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Fatalf("prove_goal before the binding = %q, want the lead refused", r.Content)
	}

	r := run("capture_command_output", map[string]any{"command": "id", "description": "reproduced the match over ssh"})
	if r.IsError {
		t.Fatalf("capture_command_output: %s", r.Content)
	}
	var captured struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &captured); err != nil {
		t.Fatal(err)
	}

	r = run("bind_finding_evidence", map[string]any{"finding_id": nodeID, "evidence_id": captured.EvidenceID})
	if r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}

	r = run("prove_goal", prove)
	if r.IsError {
		t.Fatalf("prove_goal after the binding: %s", r.Content)
	}
	if !strings.Contains(r.Content, "marked met") {
		t.Errorf("result = %q, want the goal met", r.Content)
	}

	goals, err = s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	if goals[0].State != "met" {
		t.Errorf("goal state = %q, want met", goals[0].State)
	}
}
