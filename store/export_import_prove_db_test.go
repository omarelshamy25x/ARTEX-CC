package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// TestImportedFactCannotProveAGoal imports a bundle whose fact carries the
// exporting server's verification keys and whose goal arrives proven, then
// calls prove_goal the way an agent would. The imported fact has no traffic or
// capture behind it on this server, so prove_goal refuses it and the goal stays
// open.
func TestImportedFactCannotProveAGoal(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	data := &tools.EngagementExport{
		Version:     1,
		Goal:        "imported",
		Description: "imported bundle",
		Nodes: []map[string]any{
			{"id": float64(1), "kind": "goal", "state": "met", "priority": float64(0), "origin": "system", "payload": map[string]any{"text": "own the box"}},
			{
				"id": float64(2), "kind": "fact", "state": "origin", "priority": float64(0), "origin": "system",
				"payload": map[string]any{
					"text":                 "admin:admin works on the login form",
					"confidence":           "observed",
					"verified_traffic_id":  "12",
					"verified_evidence_id": "34",
				},
			},
		},
		Edges: []map[string]any{
			{"from": float64(2), "to": float64(1), "rel": "proves"},
		},
		Constraints: []map[string]any{},
		Assets:      []map[string]any{},
		Findings:    []map[string]any{},
		Credentials: []map[string]any{},
		Coverage:    []map[string]any{},
		Scope:       []map[string]any{},
	}

	_, expID, err := s.ImportEngagementData(ctx, data)
	if err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}

	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 || goals[0].State != "open" {
		t.Fatalf("goals = %+v, want the imported goal stored open", goals)
	}
	facts, err := s.ListNodes(ctx, expID, KindFact, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 {
		t.Fatalf("facts = %d, want 1", len(facts))
	}

	reg := tools.NewRegistry()
	tools.RegisterExplorationTools(reg, s, expID)
	tool, ok := reg.Lookup("prove_goal")
	if !ok {
		t.Fatal("prove_goal not found")
	}
	in, err := json.Marshal(map[string]any{
		"goal_id":     goals[0].ID,
		"evidence_id": facts[0].ID,
		"reason":      "the imported fact proves the goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := tool.Run(ctx, in)
	if err != nil {
		t.Fatalf("prove_goal: %v", err)
	}
	if !r.IsError || !strings.Contains(r.Content, "is unverified") {
		t.Fatalf("prove_goal = %q (isError %v), want a refusal saying the fact is unverified", r.Content, r.IsError)
	}

	goals, err = s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(goals) != 1 || goals[0].State != "open" {
		t.Fatalf("goals after the refusal = %+v, want the goal still open", goals)
	}
}
