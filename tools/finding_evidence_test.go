package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

// payloadMockStore applies a node payload merge to the node it names, the way
// the store's UpdateNodeFields does, so a test can follow the value from the
// tool to prove_goal.
type payloadMockStore struct {
	*captureMockStore
}

func (m *payloadMockStore) UpdateNodeFields(_ context.Context, _, nodeID int64, _ string, merge map[string]any) error {
	if n := m.nodeMap[nodeID]; n != nil {
		if n.Payload == nil {
			n.Payload = map[string]any{}
		}
		for k, v := range merge {
			n.Payload[k] = v
		}
	}
	m.updated = merge
	return nil
}

// newFindingEvidenceSetup returns a store whose finding node 2 is a scanner
// lead standing for finding 42, and the evidence tools for task 1.
func newFindingEvidenceSetup(t *testing.T, dir string) (*payloadMockStore, *Registry) {
	t.Helper()
	ms := &payloadMockStore{newCaptureMockStore(map[string]any{})}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFinding, State: "confirmed", Payload: leadPayload()}
	return ms, evidenceTools(evidence.NewStore(dir), ms, 1)
}

func bindFinding(t *testing.T, reg *Registry, args map[string]any) Result {
	t.Helper()
	in := map[string]any{"finding_id": 2}
	for k, v := range args {
		in[k] = v
	}
	return runRegTool(t, reg, "bind_finding_evidence", in)
}

func TestBindFindingEvidence(t *testing.T) {
	t.Parallel()
	ms, reg := newFindingEvidenceSetup(t, t.TempDir())
	evidenceID := captureCommand(t, reg, product, "reproduced the match over ssh")

	r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID})
	if r.IsError {
		t.Fatalf("bind: %s", r.Content)
	}
	if !strings.Contains(r.Content, "backed by the output of evidence "+evidenceID) {
		t.Errorf("result = %q, want it to name the evidence", r.Content)
	}
	if !strings.Contains(r.Content, "prove_goal will take it now") {
		t.Errorf("result = %q, want it to say the lead is backed", r.Content)
	}
	if got := ms.updated[FindingEvidenceKey]; got != evidenceID {
		t.Errorf("stored %v = %v, want %v", FindingEvidenceKey, got, evidenceID)
	}
	if got := ms.updated[FindingEvidenceRoleKey]; got != "proof" {
		t.Errorf("stored role = %v, want proof by default", got)
	}
}

func TestBindFindingEvidenceRoles(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		role, want string
		ok         bool
	}{
		{"proof", "role proof", true},
		{"verification", "role verification", true},
		{"Verification", "role verification", true},
		{"baseline", "does not back a finding", false},
		{"supporting", "does not back a finding", false},
	} {
		ms, reg := newFindingEvidenceSetup(t, t.TempDir())
		evidenceID := captureCommand(t, reg, product, "reproduced the match")
		r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID, "role": c.role})
		if r.IsError == c.ok || !strings.Contains(r.Content, c.want) {
			t.Errorf("role %q: IsError = %v, content %q, want %q", c.role, r.IsError, r.Content, c.want)
		}
		if _, got := ms.updated[FindingEvidenceKey]; got != c.ok {
			t.Errorf("role %q: stored %v", c.role, ms.updated)
		}
	}
}

func TestBindFindingEvidenceRefusals(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"no evidence id", map[string]any{}, "finding_id and evidence_id are required"},
		{"an id that is not a capture", map[string]any{"evidence_id": "not-a-capture"}, "is not output capture_command_output recorded"},
	} {
		_, reg := newFindingEvidenceSetup(t, t.TempDir())
		r := bindFinding(t, reg, c.args)
		if !r.IsError || !strings.Contains(r.Content, c.want) {
			t.Errorf("%s: IsError = %v, content %q, want %q", c.name, r.IsError, r.Content, c.want)
		}
	}
}

// TestBindFindingEvidenceRefusesNonFinding: the id has to name a finding, so a
// fact node is refused the way bind_fact_evidence refuses a finding.
func TestBindFindingEvidenceRefusesNonFinding(t *testing.T) {
	t.Parallel()
	ms := &payloadMockStore{newCaptureMockStore(map[string]any{"summary": "a fact"})}
	reg := evidenceTools(evidence.NewStore(t.TempDir()), ms, 1)
	evidenceID := captureCommand(t, reg, product, "reproduced the match")

	r := runRegTool(t, reg, "bind_finding_evidence", map[string]any{"finding_id": 2, "evidence_id": evidenceID})
	if !r.IsError || r.Content != "finding_id must be a finding node" {
		t.Errorf("IsError = %v, content %q, want a refusal naming the node kind", r.IsError, r.Content)
	}
	if len(ms.updated) != 0 {
		t.Errorf("stored %v on a fact node", ms.updated)
	}
}

// TestBindFindingEvidenceRefusesChangedCapture: the file the capture saved has
// to still be the file it hashed, or the binding would vouch for text nobody
// recorded.
func TestBindFindingEvidenceRefusesChangedCapture(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, reg := newFindingEvidenceSetup(t, dir)
	evidenceID := captureCommand(t, reg, product, "reproduced the match")

	files, err := filepath.Glob(filepath.Join(dir, "evidence", "1", "*_poc_*.txt"))
	if err != nil || len(files) != 1 {
		t.Fatalf("evidence files = %v, err = %v", files, err)
	}
	f, err := os.OpenFile(files[0], os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\nand something the target never printed\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "changed after capture_command_output saved it") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the changed file", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceRefusesEmptyCapture: a command that printed nothing
// proves nothing, so the binding is refused rather than stored.
func TestBindFindingEvidenceRefusesEmptyCapture(t *testing.T) {
	t.Parallel()
	_, reg := newFindingEvidenceSetup(t, t.TempDir())
	evidenceID := captureCommand(t, reg, "true", "reproduced the match")

	r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "holds no output") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the empty capture", r.IsError, r.Content)
	}
}

// TestProveGoalAcceptsLeadFindingWithBoundCapture: a lead with a proof or
// verification capture bound to it proves the goal, and one bound as baseline
// or supporting does not.
func TestProveGoalAcceptsLeadFindingWithBoundCapture(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		role string
		ok   bool
		want string
	}{
		{"proof", true, "goal 1 marked met"},
		{"verification", true, "goal 1 marked met"},
		{"", false, "still a lead"},
		{"baseline", false, "still a lead"},
	} {
		payload := leadPayload()
		if c.role != "" {
			payload[FindingEvidenceKey] = "ev-capture"
			payload[FindingEvidenceRoleKey] = c.role
		}
		reg, _ := newLeadSetup(nil, payload)
		r := runProveGoal(t, reg)
		if r.IsError == c.ok || !strings.Contains(r.Content, c.want) {
			t.Errorf("role %q: IsError = %v, content %q, want %q", c.role, r.IsError, r.Content, c.want)
		}
	}
}

// TestBindFindingEvidenceRegistered: the tool has to reach a session without
// the recording proxy, which is the whole point of the capture route.
func TestBindFindingEvidenceRegistered(t *testing.T) {
	t.Parallel()
	ms := &payloadMockStore{newCaptureMockStore(map[string]any{})}
	reg := evidenceTools(evidence.NewStore(t.TempDir()), ms, 1)
	if _, ok := reg.Lookup("bind_finding_evidence"); !ok {
		t.Fatal("bind_finding_evidence is not registered by RegisterEvidenceTools")
	}
}

// TestBindFindingEvidencePayloadSurvivesProveGoal walks the real order: the
// tool writes the node payload, and prove_goal reads it back through the same
// store.
func TestBindFindingEvidencePayloadSurvivesProveGoal(t *testing.T) {
	t.Parallel()
	ms := &payloadMockStore{newCaptureMockStore(map[string]any{})}
	ms.nodeMap[1] = &Node{ID: 1, Kind: KindGoal, State: "open"}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFinding, State: "confirmed", Payload: leadPayload()}
	ms.listNodes = []Node{{ID: 1, Kind: KindGoal, State: "met"}}

	reg := NewRegistry()
	RegisterExplorationTools(reg, ms, 1)
	RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), ms, 1, 1, ExecConfig{}, nil)

	evidenceID := captureCommand(t, reg, product, "reproduced the match")
	if r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind: %s", r.Content)
	}
	if got := ms.nodeMap[2].Payload[FindingEvidenceKey]; got != evidenceID {
		t.Fatalf("node payload = %v, want the evidence id stored on the node", ms.nodeMap[2].Payload)
	}

	r := runProveGoal(t, reg)
	if r.IsError {
		t.Fatalf("prove_goal after the binding: %s", r.Content)
	}
}

// TestProveGoalRefusalNamesBothRoutes: the refusal has to say how to back the
// lead, including for a session without the proxy.
func TestProveGoalRefusalNamesBothRoutes(t *testing.T) {
	t.Parallel()
	reg, _ := newLeadSetup(nil, leadPayload())
	r := runProveGoal(t, reg)
	if !r.IsError {
		t.Fatalf("expected a refusal, got: %s", r.Content)
	}
	for _, want := range []string{"bind_finding_traffic", "bind_finding_evidence"} {
		if !strings.Contains(r.Content, want) {
			t.Errorf("refusal = %q, want it to name %s", r.Content, want)
		}
	}
}
