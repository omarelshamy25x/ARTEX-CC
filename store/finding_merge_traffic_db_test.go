package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type boundTraffic struct {
	snapshot, role, note string
	position             int
}

func findingBindings(t *testing.T, s *Store, findingID int64) []boundTraffic {
	t.Helper()
	bindings, err := s.ListFindingTraffic(context.Background(), findingID)
	if err != nil {
		t.Fatalf("ListFindingTraffic(%d): %v", findingID, err)
	}
	out := make([]boundTraffic, 0, len(bindings))
	for _, b := range bindings {
		out = append(out, boundTraffic{snapshot: b.SnapshotID, role: b.Role, note: b.Note, position: b.Position})
	}
	return out
}

func bindAll(t *testing.T, s *Store, taskID, findingID int64, bindings ...boundTraffic) {
	t.Helper()
	for _, b := range bindings {
		if err := s.BindFindingTraffic(context.Background(), taskID, findingID, b.snapshot, b.role, b.note, b.position); err != nil {
			t.Fatalf("BindFindingTraffic(%d, %s): %v", findingID, b.snapshot, err)
		}
	}
}

// TestMergeKeepsLeadBackingWithMovedProof is issue #742 end to end through the
// tools: merging a backed scanner lead that proved a goal into an unbacked one
// leaves the kept lead backed, so the report confirms it and prove_goal takes
// it for another goal.
func TestMergeKeepsLeadBackingWithMovedProof(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-lead-traffic")

	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "run code on the box"}, {Text: "read the logs"}}, false); err != nil {
		t.Fatalf("AddGoals: %v", err)
	}
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ex-proof',1,'example.com','GET','/api','https://example.com/api',200,'text/plain',0,0,'')`); err != nil {
		t.Fatal(err)
	}

	reg := tools.NewRegistry()
	tools.RegisterIngestTools(reg, s, taskID, expID)
	tools.RegisterExplorationTools(reg, s, expID)
	tools.RegisterFindingTools(reg, s, taskID, expID)
	tools.RegisterReportTools(reg, s, taskID, expID)
	tools.RegisterTrafficTools(reg, tr, s, taskID, expID, nil)
	run := func(name string, in any) tools.Result {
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
			t.Fatalf("%s: %v", name, err)
		}
		return r
	}

	lines := strings.Join([]string{
		`{"template-id":"cve-2021-44228","info":{"name":"Log4Shell","severity":"critical"},"type":"http","host":"https://example.com","matched-at":"https://example.com/api"}`,
		`{"template-id":"log4j-rce","info":{"name":"Log4j RCE","severity":"critical"},"type":"http","host":"https://example.com","matched-at":"https://example.com/api"}`,
	}, "\n")
	if r := run("ingest_scanner_output", map[string]any{"scanner": "nuclei", "output": lines}); r.IsError {
		t.Fatalf("ingest_scanner_output: %s", r.Content)
	}

	nodes, err := s.ListNodes(ctx, expID, KindFinding, 10)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("finding nodes = %v, err = %v", nodes, err)
	}
	leads := map[string]struct{ finding, node int64 }{}
	for _, n := range nodes {
		if n.Payload["status"] != FindingStatusLead {
			t.Fatalf("finding node %d payload = %+v, want a lead", n.ID, n.Payload)
		}
		id, _ := n.Payload["finding_id"].(float64)
		f, err := s.GetFinding(int64(id))
		if err != nil || f == nil {
			t.Fatalf("GetFinding(%v): %v", id, err)
		}
		leads[f.VulnClass] = struct{ finding, node int64 }{f.ID, n.ID}
	}
	a, b := leads["cve-2021-44228"], leads["log4j-rce"]
	if a.finding == 0 || b.finding == 0 {
		t.Fatalf("leads = %+v, want both templates", leads)
	}

	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 2 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	slices.SortFunc(goals, func(x, y tools.Node) int { return int(x.ID - y.ID) })

	if r := run("bind_finding_traffic", map[string]any{"finding_id": a.finding, "snapshot_id": "ex-proof", "role": "proof"}); r.IsError {
		t.Fatalf("bind_finding_traffic: %s", r.Content)
	}
	if r := run("prove_goal", map[string]any{"goal_id": goals[0].ID, "evidence_id": a.node, "reason": "reproduced"}); r.IsError {
		t.Fatalf("prove_goal with the backed lead: %s", r.Content)
	}
	if r := run("merge_findings", map[string]any{"finding_ids": []int64{a.finding, b.finding}, "primary_id": b.finding}); r.IsError {
		t.Fatalf("merge_findings: %s", r.Content)
	}

	if got := goalState(t, s, goals[0].ID); got != "met" {
		t.Fatalf("goal state after merge = %q, want met", got)
	}
	r := run("generate_report", map[string]any{})
	if r.IsError {
		t.Fatalf("generate_report: %s", r.Content)
	}
	if !strings.Contains(r.Content, "Confirmed findings: **1**") || strings.Contains(r.Content, "Unreproduced scanner leads") {
		t.Fatalf("report after merge should confirm the kept lead:\n%s", r.Content)
	}
	if r := run("prove_goal", map[string]any{"goal_id": goals[1].ID, "evidence_id": b.node, "reason": "same exchange"}); r.IsError {
		t.Fatalf("prove_goal with the kept lead = %q, want the goal met", r.Content)
	}
	if got := goalState(t, s, goals[1].ID); got != "met" {
		t.Errorf("second goal state = %q, want met", got)
	}
}

// TestMergeAppendsTrafficBindingsAfterPrimary: merged bindings follow the
// primary's in each secondary's order, an exchange already bound to the
// primary is not bound twice but gains a backing role, and the secondaries
// keep their own rows.
func TestMergeAppendsTrafficBindingsAfterPrimary(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-traffic-order")
	p, _ := addTestFinding(t, s, taskID, expID)
	s1, _ := addTestFinding(t, s, taskID, expID)
	s2, _ := addTestFinding(t, s, taskID, expID)

	bindAll(t, s, taskID, p,
		boundTraffic{snapshot: "p-base", role: "baseline", position: 0},
		boundTraffic{snapshot: "shared", role: "supporting", note: "primary note", position: 1},
		boundTraffic{snapshot: "kept-proof", role: "proof", note: "primary proof", position: 2},
	)
	s1Bindings := []boundTraffic{
		{snapshot: "s1-proof", role: "proof", note: "reproduced", position: 0},
		{snapshot: "shared", role: "verification", note: "secondary note", position: 1},
		{snapshot: "later", role: "baseline", position: 2},
		{snapshot: "kept-proof", role: "verification", position: 3},
	}
	bindAll(t, s, taskID, s1, s1Bindings...)
	bindAll(t, s, taskID, s2,
		boundTraffic{snapshot: "later", role: "verification", position: 0},
		boundTraffic{snapshot: "s2-extra", role: "supporting", position: 1},
	)

	if _, err := s.MergeFindings(ctx, taskID, p, []int64{s1, s2}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}

	want := []boundTraffic{
		{snapshot: "p-base", role: "baseline", position: 0},
		{snapshot: "shared", role: "verification", note: "primary note", position: 1},
		{snapshot: "kept-proof", role: "proof", note: "primary proof", position: 2},
		{snapshot: "s1-proof", role: "proof", note: "reproduced", position: 3},
		{snapshot: "later", role: "verification", position: 4},
		{snapshot: "s2-extra", role: "supporting", position: 5},
	}
	if got := findingBindings(t, s, p); !slices.Equal(got, want) {
		t.Errorf("primary bindings =\n%+v\nwant\n%+v", got, want)
	}
	if got := findingBindings(t, s, s1); !slices.Equal(got, s1Bindings) {
		t.Errorf("merged secondary bindings = %+v, want its own kept %+v", got, s1Bindings)
	}
}

// TestMergeWithoutTrafficBindingsLeavesThemAlone: secondaries with nothing
// bound leave the primary's bindings as they were, and a merge where nothing
// is bound adds none.
func TestMergeWithoutTrafficBindingsLeavesThemAlone(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-traffic-none")
	p, _ := addTestFinding(t, s, taskID, expID)
	sec, _ := addTestFinding(t, s, taskID, expID)
	q, _ := addTestFinding(t, s, taskID, expID)
	other, _ := addTestFinding(t, s, taskID, expID)

	own := []boundTraffic{
		{snapshot: "p-1", role: "supporting", note: "n", position: 0},
		{snapshot: "p-2", role: "baseline", position: 4},
	}
	bindAll(t, s, taskID, p, own...)
	before, err := s.ListFindingTraffic(ctx, p)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.MergeFindings(ctx, taskID, p, []int64{sec}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	after, err := s.ListFindingTraffic(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(after, before) {
		t.Errorf("primary bindings = %+v, want unchanged %+v", after, before)
	}

	if _, err := s.MergeFindings(ctx, taskID, q, []int64{other}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	for _, id := range []int64{q, other} {
		if got := findingBindings(t, s, id); len(got) != 0 {
			t.Errorf("finding %d bindings = %+v, want none", id, got)
		}
	}
}

// TestMergeChainCarriesTrafficBindingsToRoot: a merge into an already merged
// finding binds the traffic to the live root it resolves to, and merging that
// root on carries every binding it gathered.
func TestMergeChainCarriesTrafficBindingsToRoot(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-traffic-chain")
	a, _ := addTestFinding(t, s, taskID, expID)
	b, _ := addTestFinding(t, s, taskID, expID)
	c, _ := addTestFinding(t, s, taskID, expID)
	d, _ := addTestFinding(t, s, taskID, expID)
	for id, snap := range map[int64]string{a: "a", b: "b", c: "c", d: "d"} {
		bindAll(t, s, taskID, id, boundTraffic{snapshot: snap, role: "proof", position: 0})
	}

	if _, err := s.MergeFindings(ctx, taskID, b, []int64{a}); err != nil {
		t.Fatalf("merge a into b: %v", err)
	}
	merged, err := s.MergeFindings(ctx, taskID, a, []int64{c})
	if err != nil {
		t.Fatalf("merge c into merged a: %v", err)
	}
	if merged.ID != b {
		t.Fatalf("merge resolved to %d, want root %d", merged.ID, b)
	}
	want := []boundTraffic{
		{snapshot: "b", role: "proof", position: 0},
		{snapshot: "a", role: "proof", position: 1},
		{snapshot: "c", role: "proof", position: 2},
	}
	if got := findingBindings(t, s, b); !slices.Equal(got, want) {
		t.Errorf("root bindings = %+v, want %+v", got, want)
	}
	if got := findingBindings(t, s, a); !slices.Equal(got, []boundTraffic{{snapshot: "a", role: "proof", position: 0}}) {
		t.Errorf("merged a bindings = %+v, want only its own", got)
	}

	if _, err := s.MergeFindings(ctx, taskID, d, []int64{b}); err != nil {
		t.Fatalf("merge b into d: %v", err)
	}
	want = []boundTraffic{{snapshot: "d", role: "proof", position: 0}}
	for i, snap := range []string{"b", "a", "c"} {
		want = append(want, boundTraffic{snapshot: snap, role: "proof", position: i + 1})
	}
	if got := findingBindings(t, s, d); !slices.Equal(got, want) {
		t.Errorf("new root bindings = %+v, want %+v", got, want)
	}
}

// TestBindDuringMergeCopyDoesNotDeadlock: a bind_finding_traffic of an exchange
// the merge is copying onto the same primary waits for the merge instead of
// inserting first and then waiting on the primary's row lock, which the merge
// holds while it waits on that insert.
func TestBindDuringMergeCopyDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "merge-traffic-bind-race")
	p, _ := addTestFinding(t, s, taskID, expID)
	sec, _ := addTestFinding(t, s, taskID, expID)
	bindAll(t, s, taskID, sec, boundTraffic{snapshot: "shared", role: "proof", position: 0})

	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := lockFindingTx(ctx, tx, taskID, p); err != nil {
		t.Fatal(err)
	}
	var mergePID int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&mergePID); err != nil {
		t.Fatal(err)
	}

	bound := make(chan error, 1)
	go func() {
		bound <- s.BindFindingTraffic(ctx, taskID, p, "shared", "supporting", "bound during the merge", 0)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting bool
		if err := s.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, mergePID,
		).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("bind did not wait on the merge's lock of the primary")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := copyTrafficBindingsTx(ctx, tx, sec, p); err != nil {
		t.Fatalf("copyTrafficBindingsTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := <-bound; err != nil {
		t.Fatalf("BindFindingTraffic: %v", err)
	}
	want := []boundTraffic{{snapshot: "shared", role: "supporting", note: "bound during the merge", position: 0}}
	if got := findingBindings(t, s, p); !slices.Equal(got, want) {
		t.Errorf("primary bindings = %+v, want the later bind's %+v", got, want)
	}
}
