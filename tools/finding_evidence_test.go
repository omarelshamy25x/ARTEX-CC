package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

// bindingMockStore keeps finding-evidence bindings in memory the way the store
// keeps them in their table, and resolves a task-scoped finding id to the node
// it stands for, so a test can follow the value from the tool to prove_goal.
type bindingMockStore struct {
	*captureMockStore
	mu       sync.Mutex
	findings map[int64]*TaskFinding
	bindings map[int64][]EvidenceBinding
	nextID   int64
}

func (m *bindingMockStore) TaskFinding(_ context.Context, _, findingID int64) (*TaskFinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.findings[findingID]
	if !ok {
		return nil, nil
	}
	cp := *f
	return &cp, nil
}

func (m *bindingMockStore) BindFindingEvidence(_ context.Context, _, findingID int64, evidenceID, role string, position int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, b := range m.bindings[findingID] {
		if b.EvidenceID == evidenceID {
			m.bindings[findingID][i].Role = role
			m.bindings[findingID][i].Position = position
			return nil
		}
	}
	m.nextID++
	m.bindings[findingID] = append(m.bindings[findingID], EvidenceBinding{
		ID: m.nextID, FindingID: findingID, EvidenceID: evidenceID, Role: role, Position: position,
	})
	return nil
}

func (m *bindingMockStore) ListFindingEvidence(_ context.Context, findingID int64) ([]EvidenceBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]EvidenceBinding(nil), m.bindings[findingID]...), nil
}

func (m *bindingMockStore) ListFindingEvidenceByFinding(_ context.Context, findingIDs []int64) (map[int64][]EvidenceBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int64][]EvidenceBinding)
	for _, id := range findingIDs {
		if list := m.bindings[id]; len(list) > 0 {
			out[id] = append([]EvidenceBinding(nil), list...)
		}
	}
	return out, nil
}

func (m *bindingMockStore) FindingEvidenceCount(_ context.Context, findingID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.bindings[findingID]), nil
}

func (m *bindingMockStore) LiveFinding(_ context.Context, _, findingID int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[int64]bool{}
	for findingID != 0 {
		f, ok := m.findings[findingID]
		if !ok || seen[findingID] {
			return 0, nil
		}
		seen[findingID] = true
		if f.MergedInto == 0 {
			return findingID, nil
		}
		findingID = f.MergedInto
	}
	return 0, nil
}

func (m *bindingMockStore) EvidenceBindingFinding(_ context.Context, _ int64, evidenceID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for findingID, list := range m.bindings {
		for _, b := range list {
			if b.EvidenceID == evidenceID {
				return findingID, nil
			}
		}
	}
	return 0, nil
}

// newFindingEvidenceSetup returns a store whose finding 6 stands on node 9, the
// two id spaces deliberately apart the way they are once a few findings and
// intents exist, and the evidence tools for task 1.
func newFindingEvidenceSetup(t *testing.T, dir string) (*bindingMockStore, *Registry) {
	t.Helper()
	ms := &bindingMockStore{
		captureMockStore: newCaptureMockStore(map[string]any{}),
		findings: map[int64]*TaskFinding{
			6: {ID: 6, NodeID: 9, Status: FindingStatusLead, Worker: "scanner:nuclei", CreatedAt: time.Unix(0, 0)},
		},
		bindings: map[int64][]EvidenceBinding{},
	}
	ms.nodeMap[9] = &Node{ID: 9, Kind: KindFinding, State: "confirmed", Payload: leadPayload()}
	return ms, evidenceTools(evidence.NewStore(dir), ms, 1)
}

func bindFinding(t *testing.T, reg *Registry, args map[string]any) Result {
	t.Helper()
	in := map[string]any{"finding_id": 6}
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
	if !strings.Contains(r.Content, "finding 6 (node 9) is backed by the output of evidence "+evidenceID) {
		t.Errorf("result = %q, want it to name the finding and its node", r.Content)
	}
	if !strings.Contains(r.Content, "prove_goal will take it now") {
		t.Errorf("result = %q, want it to say the lead is backed", r.Content)
	}
	got, err := ms.ListFindingEvidence(context.Background(), 6)
	if err != nil || len(got) != 1 {
		t.Fatalf("bindings = %v, err = %v, want one on finding 6", got, err)
	}
	if got[0].EvidenceID != evidenceID || got[0].Role != "proof" {
		t.Errorf("binding = %+v, want the capture as proof", got[0])
	}
	if other, _ := ms.ListFindingEvidence(context.Background(), 9); len(other) != 0 {
		t.Errorf("finding 9 has bindings %v: the node id is not a finding id", other)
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
		if got, _ := ms.ListFindingEvidence(context.Background(), 6); (len(got) == 1) != c.ok {
			t.Errorf("role %q: bindings = %v", c.role, got)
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

// TestBindFindingEvidenceRefusesUnknownFinding: the id has to name a finding of
// this engagement, so a node id that is not a finding id, or another
// engagement's finding, is refused rather than bound.
func TestBindFindingEvidenceRefusesUnknownFinding(t *testing.T) {
	t.Parallel()
	ms, reg := newFindingEvidenceSetup(t, t.TempDir())
	evidenceID := captureCommand(t, reg, product, "reproduced the match")

	r := runRegTool(t, reg, "bind_finding_evidence", map[string]any{"finding_id": 9, "evidence_id": evidenceID})
	if !r.IsError || r.Content != "finding 9 is not a finding of this engagement" {
		t.Errorf("IsError = %v, content %q, want a refusal naming the id", r.IsError, r.Content)
	}
	if got, _ := ms.ListFindingEvidence(context.Background(), 9); len(got) != 0 {
		t.Errorf("stored %v on node 9", got)
	}
}

// TestBindFindingEvidenceRefusesCaptureForAnotherFinding: a capture recorded
// against one finding does not back another.
func TestBindFindingEvidenceRefusesCaptureForAnotherFinding(t *testing.T) {
	t.Parallel()
	_, reg := newFindingEvidenceSetup(t, t.TempDir())
	r := runRegTool(t, reg, "capture_command_output", map[string]any{
		"command": "id", "description": "reproduced the match", "finding_id": 7,
	})
	if r.IsError {
		t.Fatalf("capture: %s", r.Content)
	}
	var captured struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &captured); err != nil {
		t.Fatal(err)
	}

	bind := bindFinding(t, reg, map[string]any{"evidence_id": captured.EvidenceID})
	if !bind.IsError || !strings.Contains(bind.Content, "was captured for finding 7, not finding 6") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the other finding", bind.IsError, bind.Content)
	}
}

// TestBindFindingEvidenceRefusesCaptureBoundToAnotherLead: one capture backs
// one finding, so the same output cannot prove two leads.
func TestBindFindingEvidenceRefusesCaptureBoundToAnotherLead(t *testing.T) {
	t.Parallel()
	ms, reg := newFindingEvidenceSetup(t, t.TempDir())
	ms.findings[7] = &TaskFinding{ID: 7, NodeID: 10, Status: FindingStatusLead, CreatedAt: time.Unix(0, 0)}
	evidenceID := captureCommand(t, reg, product, "reproduced the match")

	if r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID}); r.IsError {
		t.Fatalf("first bind: %s", r.Content)
	}
	r := runRegTool(t, reg, "bind_finding_evidence", map[string]any{"finding_id": 7, "evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "is already bound to finding 6") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the finding it backs", r.IsError, r.Content)
	}
}

// TestBindFindingEvidenceRefusesCaptureBeforeLead: a capture that started
// before the lead was imported cannot be its reproduction, which is how the
// scanner run itself would otherwise prove the goal it only guessed at.
func TestBindFindingEvidenceRefusesCaptureBeforeLead(t *testing.T) {
	t.Parallel()
	ms, reg := newFindingEvidenceSetup(t, t.TempDir())
	evidenceID := captureCommand(t, reg, "nuclei -u https://host -jsonl", "the scan that reported the lead")
	ms.findings[6].CreatedAt = time.Unix(0, 1<<40)

	r := bindFinding(t, reg, map[string]any{"evidence_id": evidenceID})
	if !r.IsError || !strings.Contains(r.Content, "before finding 6 was imported") {
		t.Errorf("IsError = %v, content %q, want a refusal naming the lead's import time", r.IsError, r.Content)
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
		var bound []EvidenceBinding
		if c.role != "" {
			bound = []EvidenceBinding{{ID: 1, FindingID: 42, EvidenceID: "ev-capture", Role: c.role, Position: 0}}
		}
		reg, _ := newLeadSetup(nil, bound, leadPayload())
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
	ms := &bindingMockStore{captureMockStore: newCaptureMockStore(map[string]any{}), findings: map[int64]*TaskFinding{}, bindings: map[int64][]EvidenceBinding{}}
	reg := evidenceTools(evidence.NewStore(t.TempDir()), ms, 1)
	if _, ok := reg.Lookup("bind_finding_evidence"); !ok {
		t.Fatal("bind_finding_evidence is not registered by RegisterEvidenceTools")
	}
}

// TestBindFindingEvidenceSurvivesProveGoal walks the real order: the tool
// records the binding, and prove_goal reads it back through the same store.
func TestBindFindingEvidenceSurvivesProveGoal(t *testing.T) {
	t.Parallel()
	ms := &bindingMockStore{
		captureMockStore: newCaptureMockStore(map[string]any{}),
		findings: map[int64]*TaskFinding{
			42: {ID: 42, NodeID: 2, Status: FindingStatusLead, CreatedAt: time.Unix(0, 0)},
		},
		bindings: map[int64][]EvidenceBinding{},
	}
	ms.nodeMap[1] = &Node{ID: 1, Kind: KindGoal, State: "open"}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFinding, State: "confirmed", Payload: leadPayload()}
	ms.listNodes = []Node{{ID: 1, Kind: KindGoal, State: "met"}}

	reg := NewRegistry()
	RegisterExplorationTools(reg, ms, 1)
	RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), ms, 1, 1, ExecConfig{}, nil)

	evidenceID := captureCommand(t, reg, product, "reproduced the match")
	if r := runRegTool(t, reg, "bind_finding_evidence", map[string]any{"finding_id": 42, "evidence_id": evidenceID}); r.IsError {
		t.Fatalf("bind: %s", r.Content)
	}
	if got, _ := ms.ListFindingEvidence(context.Background(), 42); len(got) != 1 {
		t.Fatalf("bindings = %v, want the capture bound to finding 42", got)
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
	reg, _ := newLeadSetup(nil, nil, leadPayload())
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
