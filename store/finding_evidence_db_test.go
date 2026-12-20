package store

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// findingEvidenceHarness is a store with one goal, a registry holding the
// evidence and exploration tools, and a run helper, so a test can follow a
// capture from the tool to prove_goal.
type findingEvidenceHarness struct {
	t     *testing.T
	s     *Store
	ctx   context.Context
	expID int64
	task  int64
	reg   *tools.Registry
	goal  int64
}

func newFindingEvidenceHarness(t *testing.T, goal string) *findingEvidenceHarness {
	t.Helper()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-evidence")
	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: goal}}, false); err != nil {
		t.Fatalf("AddGoals: %v", err)
	}
	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	reg := tools.NewRegistry()
	tools.RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), s, taskID, expID, tools.ExecConfig{}, nil)
	tools.RegisterExplorationTools(reg, s, expID)
	return &findingEvidenceHarness{t: t, s: s, ctx: ctx, expID: expID, task: taskID, reg: reg, goal: goals[0].ID}
}

func (h *findingEvidenceHarness) run(name string, in map[string]any) tools.Result {
	h.t.Helper()
	tool, ok := h.reg.Lookup(name)
	if !ok {
		h.t.Fatalf("%s not registered", name)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		h.t.Fatal(err)
	}
	r, err := tool.Run(h.ctx, raw)
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

// lead imports a scanner finding and returns its task-scoped finding id and
// its graph node id, which are different numbers.
func (h *findingEvidenceHarness) lead(name string) (findingID, nodeID int64) {
	h.t.Helper()
	findingID, nodeID, err := h.s.AddFinding(h.ctx, tools.FindingInput{
		TaskID:        h.task,
		ExplorationID: h.expID,
		VulnClass:     "cve-2021-44228",
		Name:          name,
		Severity:      "critical",
		Summary:       "nuclei: " + name,
		Evidence:      "template: cve-2021-44228, host: https://example.com",
		Worker:        "scanner:nuclei",
		Status:        tools.FindingStatusLead,
	})
	if err != nil {
		h.t.Fatalf("AddFinding: %v", err)
	}
	return findingID, nodeID
}

func (h *findingEvidenceHarness) capture(findingID int64, command, description string) string {
	h.t.Helper()
	in := map[string]any{"command": command, "description": description}
	if findingID > 0 {
		in["finding_id"] = findingID
	}
	r := h.run("capture_command_output", in)
	if r.IsError {
		h.t.Fatalf("capture_command_output: %s", r.Content)
	}
	var captured struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &captured); err != nil {
		h.t.Fatal(err)
	}
	return captured.EvidenceID
}

// proveGoal asks prove_goal to take the lead's node as the goal's evidence.
func (h *findingEvidenceHarness) proveGoal(nodeID int64) tools.Result {
	h.t.Helper()
	return h.run("prove_goal", map[string]any{"goal_id": h.goal, "evidence_id": nodeID, "reason": "the scanner matched the template"})
}

// TestBindFindingEvidenceProvesLead walks the capture route end to end: a
// scanner lead is refused until the output of a captured command is bound to
// it, and proves the goal once it is.
func TestBindFindingEvidenceProvesLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	findingID, nodeID := h.lead("Log4Shell")

	if r := h.proveGoal(nodeID); !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Fatalf("prove_goal before the binding = %q, want the lead refused", r.Content)
	}

	evidenceID := h.capture(findingID, "id", "reproduced the match over ssh")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}

	r := h.proveGoal(nodeID)
	if r.IsError {
		t.Fatalf("prove_goal after the binding: %s", r.Content)
	}
	if !strings.Contains(r.Content, "marked met") {
		t.Errorf("result = %q, want the goal met", r.Content)
	}
	goals, err := h.s.ListNodes(h.ctx, h.expID, KindGoal, 10)
	if err != nil || len(goals) != 1 || goals[0].State != "met" {
		t.Fatalf("goals = %v, err = %v, want the goal met", goals, err)
	}
}

// TestBindFindingEvidenceTakesTheFindingID: the tool takes the task-scoped
// finding id every other finding tool takes, so with the two id spaces apart
// it must bind the finding it was given and leave the finding whose node id
// happens to match untouched.
func TestBindFindingEvidenceTakesTheFindingID(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	firstFinding, firstNode := h.lead("first")
	secondFinding, secondNode := h.lead("second")
	if firstFinding == firstNode || secondFinding == secondNode {
		t.Fatalf("finding %d/node %d and finding %d/node %d share an id space; the test proves nothing", firstFinding, firstNode, secondFinding, secondNode)
	}

	evidenceID := h.capture(secondFinding, "id", "reproduced the second match")
	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondFinding, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind_finding_evidence: %s", r.Content)
	}

	bound, err := h.s.ListFindingEvidence(h.ctx, secondFinding)
	if err != nil || len(bound) != 1 || bound[0].EvidenceID != evidenceID {
		t.Fatalf("bindings of finding %d = %v, err = %v, want the capture", secondFinding, bound, err)
	}
	if other, err := h.s.ListFindingEvidence(h.ctx, firstFinding); err != nil || len(other) != 0 {
		t.Errorf("finding %d has bindings %v, err = %v: the node id is not a finding id", firstFinding, other, err)
	}
	if r := h.proveGoal(firstNode); !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Errorf("prove_goal on the untouched finding = %q, want it still a lead", r.Content)
	}
	if r := h.proveGoal(secondNode); r.IsError {
		t.Errorf("prove_goal on the finding that was bound: %s", r.Content)
	}
}

// TestBindFindingEvidenceRefusesCaptureBeforeLead: the scan that reported the
// lead cannot be the lead's reproduction.
func TestBindFindingEvidenceRefusesCaptureBeforeLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	scan := h.capture(0, "nuclei -u https://example.com -jsonl", "the scan that reported the lead")
	findingID, _ := h.lead("Log4Shell")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": findingID, "evidence_id": scan})
	if !r.IsError || !strings.Contains(r.Content, "before finding "+itoa(findingID)+" was imported") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the lead's import time", r.IsError, r.Content)
	}
	if bound, _ := h.s.ListFindingEvidence(h.ctx, findingID); len(bound) != 0 {
		t.Errorf("bindings = %v, want none", bound)
	}
}

// TestBindFindingEvidenceRefusesCaptureForAnotherFinding: a capture recorded
// against one finding does not back another.
func TestBindFindingEvidenceRefusesCaptureForAnotherFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	firstFinding, _ := h.lead("first")
	secondFinding, _ := h.lead("second")
	evidenceID := h.capture(firstFinding, "id", "reproduced the first match")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondFinding, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "was captured for finding "+itoa(firstFinding)) {
		t.Errorf("IsError = %v, content %q, want a refusal naming the finding it was captured for", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceRefusesCaptureBoundToAnotherLead: one reproduction
// backs one lead, so the same output cannot prove two.
func TestBindFindingEvidenceRefusesCaptureBoundToAnotherLead(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	firstFinding, _ := h.lead("first")
	secondFinding, _ := h.lead("second")
	evidenceID := h.capture(0, "id", "reproduced the match")

	if r := h.run("bind_finding_evidence", map[string]any{"finding_id": firstFinding, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("first bind: %s", r.Content)
	}
	r := h.run("bind_finding_evidence", map[string]any{"finding_id": secondFinding, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "already bound to finding "+itoa(firstFinding)) {
		t.Errorf("IsError = %v, content %q, want a refusal naming the finding it backs", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceRefusesAnotherEngagementsFinding: the finding id is
// task-scoped, so another engagement's finding is refused.
func TestBindFindingEvidenceRefusesAnotherEngagementsFinding(t *testing.T) {
	t.Parallel()
	h := newFindingEvidenceHarness(t, "own the box")
	otherTask, otherExp, err := h.s.CreateEngagement(h.ctx, "other goal", "other engagement")
	if err != nil {
		t.Fatalf("CreateEngagement: %v", err)
	}
	otherFinding, _, err := h.s.AddFinding(h.ctx, tools.FindingInput{
		TaskID: otherTask, ExplorationID: otherExp, VulnClass: "xss", Name: "elsewhere",
		Severity: "high", Summary: "elsewhere", Evidence: "elsewhere", Worker: "worker",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	findingID, _ := h.lead("Log4Shell")
	evidenceID := h.capture(findingID, "id", "reproduced the match")

	r := h.run("bind_finding_evidence", map[string]any{"finding_id": otherFinding, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "is not a finding of this engagement") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the engagement", r.IsError, r.Content)
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
