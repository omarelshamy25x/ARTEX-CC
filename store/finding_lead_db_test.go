package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// TestAddFindingLeadStatus: a scanner import is stored in the lead status, on
// the findings row and on the node prove_goal reads.
func TestAddFindingLeadStatus(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "lead-status")

	findingID, nodeID, err := s.AddFinding(ctx, tools.FindingInput{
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

	f, err := s.GetFinding(findingID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if f == nil || f.Status != FindingStatusLead {
		t.Fatalf("finding = %+v, want status %q", f, FindingStatusLead)
	}

	node, err := s.NodeDetail(ctx, nodeID)
	if err != nil {
		t.Fatalf("NodeDetail: %v", err)
	}
	if node == nil || node.Payload["status"] != FindingStatusLead {
		t.Fatalf("node payload = %+v, want status %q on the node", node, FindingStatusLead)
	}
}

// TestReportedFindingStaysPending: a finding someone reported keeps the old
// default, so the lead rule does not reach it.
func TestReportedFindingStaysPending(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "reported-pending")

	findingID, nodeID, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID:        taskID,
		ExplorationID: expID,
		VulnClass:     "idor",
		Name:          "IDOR on /api/user",
		Severity:      "high",
		Summary:       "another user's record is readable",
		Worker:        "worker:recon-1",
	})
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	f, err := s.GetFinding(findingID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if f == nil || f.Status != FindingStatusPending {
		t.Fatalf("finding = %+v, want status %q", f, FindingStatusPending)
	}
	node, err := s.NodeDetail(ctx, nodeID)
	if err != nil {
		t.Fatalf("NodeDetail: %v", err)
	}
	if _, ok := node.Payload["status"]; ok {
		t.Fatalf("node payload = %+v, want no status key on a reported finding", node.Payload)
	}
}

// TestScannerLeadCannotProveGoalUntilTrafficIsBound is the behavior the issue
// asks for, end to end through the tools: a nuclei match imported by
// ingest_scanner_output cannot prove a goal, and proves it once the reproduced
// exchange is bound as proof.
func TestScannerLeadCannotProveGoalUntilTrafficIsBound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "lead-prove")

	if _, err := s.AddGoals(ctx, expID, []tools.GoalInput{{Text: "own the box"}}, false); err != nil {
		t.Fatalf("AddGoals: %v", err)
	}

	reg := tools.NewRegistry()
	tools.RegisterIngestTools(reg, s, taskID, expID)
	tools.RegisterExplorationTools(reg, s, expID)

	ingest, ok := reg.Lookup("ingest_scanner_output")
	if !ok {
		t.Fatal("ingest_scanner_output not found")
	}
	line := `{"template-id":"cve-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"Remote code execution via Log4j"},"type":"http","host":"https://example.com","matched-at":"https://example.com/api"}`
	r, err := ingest.Run(ctx, json.RawMessage(fmt.Sprintf(`{"scanner":"nuclei","output":%q}`, line)))
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if r.IsError {
		t.Fatalf("ingest failed: %s", r.Content)
	}

	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	findings, err := s.ListNodes(ctx, expID, KindFinding, 10)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %v, err = %v", findings, err)
	}
	findingID, _ := findings[0].Payload["finding_id"].(float64)
	if findingID == 0 {
		t.Fatalf("finding node payload = %+v, want a finding_id", findings[0].Payload)
	}

	prove, ok := reg.Lookup("prove_goal")
	if !ok {
		t.Fatal("prove_goal not found")
	}
	body, err := json.Marshal(map[string]any{
		"goal_id":     goals[0].ID,
		"evidence_id": findings[0].ID,
		"reason":      "the scanner matched the template",
	})
	if err != nil {
		t.Fatal(err)
	}

	r, err = prove.Run(ctx, body)
	if err != nil {
		t.Fatalf("prove_goal: %v", err)
	}
	if !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Fatalf("prove_goal on an unbound lead = %q, want a refusal naming the lead", r.Content)
	}

	if err := s.BindFindingTraffic(ctx, taskID, int64(findingID), "snap-proof-1", "proof", "reproduced through the proxy", 0); err != nil {
		t.Fatalf("BindFindingTraffic: %v", err)
	}

	r, err = prove.Run(ctx, body)
	if err != nil {
		t.Fatalf("prove_goal: %v", err)
	}
	if r.IsError {
		t.Fatalf("prove_goal after binding proof = %q, want the goal met", r.Content)
	}

	goals, err = s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if goals[0].State != "met" {
		t.Fatalf("goal state = %q, want met", goals[0].State)
	}
}

// TestReportListsScannerLeadApartUntilTrafficIsBound is issue #709 end to end:
// generate_report does not count a nuclei match as confirmed until the
// reproduced exchange is bound as proof, when prove_goal would take it too.
func TestReportListsScannerLeadApartUntilTrafficIsBound(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "lead-report")

	reg := tools.NewRegistry()
	tools.RegisterIngestTools(reg, s, taskID, expID)
	tools.RegisterReportTools(reg, s, taskID, expID)

	if _, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID,
		VulnClass: "idor", Name: "IDOR on /api/user", Severity: "high", Summary: "another user's record is readable",
	}); err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	ingest, _ := reg.Lookup("ingest_scanner_output")
	line := `{"template-id":"cve-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"Remote code execution via Log4j"},"type":"http","host":"https://example.com","matched-at":"https://example.com/api"}`
	r, err := ingest.Run(ctx, json.RawMessage(fmt.Sprintf(`{"scanner":"nuclei","output":%q}`, line)))
	if err != nil || r.IsError {
		t.Fatalf("ingest: %v %s", err, r.Content)
	}
	findings, err := s.ListNodes(ctx, expID, KindFinding, 10)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	var leadID int64
	for _, n := range findings {
		if n.Payload["status"] == FindingStatusLead {
			id, _ := n.Payload["finding_id"].(float64)
			leadID = int64(id)
		}
	}
	if leadID == 0 {
		t.Fatalf("no lead finding among %+v", findings)
	}

	report, _ := reg.Lookup("generate_report")
	run := func() string {
		t.Helper()
		r, err := report.Run(ctx, json.RawMessage(`{}`))
		if err != nil || r.IsError {
			t.Fatalf("generate_report: %v %s", err, r.Content)
		}
		return r.Content
	}

	out := run()
	confirmed, leads, ok := strings.Cut(out, "## Unreproduced scanner leads\n")
	if !ok || !strings.Contains(out, "Confirmed findings: **1**") || !strings.Contains(out, "Unreproduced scanner leads: **1**") {
		t.Fatalf("report before binding should count one confirmed finding and one lead:\n%s", out)
	}
	if strings.Contains(confirmed, "Log4Shell") || !strings.Contains(leads, "Log4Shell") {
		t.Fatalf("Log4Shell should be listed only as a lead:\n%s", out)
	}

	if err := s.BindFindingTraffic(ctx, taskID, leadID, "snap-base", "baseline", "", 0); err != nil {
		t.Fatalf("BindFindingTraffic: %v", err)
	}
	if out := run(); !strings.Contains(out, "Unreproduced scanner leads: **1**") {
		t.Fatalf("a baseline binding should not back the lead:\n%s", out)
	}

	if err := s.BindFindingTraffic(ctx, taskID, leadID, "snap-proof", "proof", "reproduced through the proxy", 1); err != nil {
		t.Fatalf("BindFindingTraffic: %v", err)
	}
	out = run()
	if !strings.Contains(out, "Confirmed findings: **2**") || strings.Contains(out, "Unreproduced scanner leads") {
		t.Fatalf("report after binding proof should count the lead as confirmed:\n%s", out)
	}
	if !strings.Contains(out, "Log4Shell\n\n_Scanner lead, backed by recorded traffic bound as proof or verification._") {
		t.Errorf("backed lead should be marked as a scanner lead:\n%s", out)
	}
}

// TestMigrationMarksScannerFindingsAsLeads: a database that predates the lead
// status holds scanner imports as pending, and they can prove goals until the
// migration moves them, on the row and on the node prove_goal reads.
func TestMigrationMarksScannerFindingsAsLeads(t *testing.T) {
	t.Parallel()
	s, migrate := migrationDB(t)
	ctx := context.Background()
	migrate("0017")
	taskID, expID := testEngagement(t, s, "lead-backfill")

	insert := func(worker string) (findingID, nodeID int64) {
		t.Helper()
		if err := s.QueryRowContext(ctx,
			`INSERT INTO exploration_nodes (exploration_id, kind, payload, state, origin)
			 VALUES ($1, 'finding', '{"summary":"x"}', 'confirmed', 'worker') RETURNING id`,
			expID).Scan(&nodeID); err != nil {
			t.Fatal(err)
		}
		if err := s.QueryRowContext(ctx,
			`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, report)
			 VALUES ($1, $2, 'cve-2021-44228', 'Log4Shell', 'critical', 'x', 'template: x', $3, '[]', 'pending', '') RETURNING id`,
			taskID, nodeID, worker).Scan(&findingID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ExecContext(ctx,
			`UPDATE exploration_nodes SET payload = jsonb_set(payload, '{finding_id}', to_jsonb($1::bigint)) WHERE id = $2`,
			findingID, nodeID); err != nil {
			t.Fatal(err)
		}
		return findingID, nodeID
	}
	scannerFinding, scannerNode := insert("scanner:nuclei")
	reportedFinding, reportedNode := insert("worker:recon-1")

	migrate("9999")

	f, err := s.GetFinding(scannerFinding)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if f == nil || f.Status != FindingStatusLead {
		t.Fatalf("scanner finding status = %+v, want %q", f, FindingStatusLead)
	}
	node, err := s.NodeDetail(ctx, scannerNode)
	if err != nil {
		t.Fatalf("NodeDetail: %v", err)
	}
	if node.Payload["status"] != FindingStatusLead {
		t.Fatalf("scanner finding node payload = %+v, want status %q", node.Payload, FindingStatusLead)
	}

	f, err = s.GetFinding(reportedFinding)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if f == nil || f.Status != FindingStatusPending {
		t.Fatalf("reported finding status = %+v, want %q", f, FindingStatusPending)
	}
	node, err = s.NodeDetail(ctx, reportedNode)
	if err != nil {
		t.Fatalf("NodeDetail: %v", err)
	}
	if _, ok := node.Payload["status"]; ok {
		t.Fatalf("reported finding node payload = %+v, want no status key", node.Payload)
	}
}

// TestImportedScannerFindingArrivesAsLead: a bundle from a server that predates
// the lead status carries its scanner findings as pending, with no status key on
// the node, and import copies them as they arrive. Imported, they must still be
// refused as leads, on the row and on the node.
func TestImportedScannerFindingArrivesAsLead(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()

	data := &tools.EngagementExport{
		Version:     1,
		Goal:        "imported",
		Description: "bundle from an older server",
		Nodes: []map[string]any{
			{"id": float64(1), "kind": "goal", "state": "open", "priority": float64(0), "origin": "system", "payload": map[string]any{"text": "own the box"}},
			{"id": float64(2), "kind": "finding", "state": "confirmed", "priority": float64(0), "origin": "worker", "payload": map[string]any{"finding_id": float64(7), "summary": "nuclei: Log4Shell"}},
		},
		Findings: []map[string]any{
			{
				"id": float64(7), "node_id": float64(2), "vulnclass": "cve-2021-44228",
				"name": "Log4Shell", "severity": "critical", "summary": "nuclei: Log4Shell",
				"evidence": "template: cve-2021-44228", "worker": "scanner:nuclei",
				"status": "pending", "asset_ids": []any{},
			},
		},
		Edges:       []map[string]any{},
		Constraints: []map[string]any{},
		Assets:      []map[string]any{},
		Credentials: []map[string]any{},
		Coverage:    []map[string]any{},
		Scope:       []map[string]any{},
	}

	_, expID, err := s.ImportEngagementData(ctx, data)
	if err != nil {
		t.Fatalf("ImportEngagementData: %v", err)
	}

	findings, err := s.ListFindings(ctx, expID)
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].Status != FindingStatusLead {
		t.Fatalf("imported finding status = %q, want %q", findings[0].Status, FindingStatusLead)
	}

	nodes, err := s.ListNodes(ctx, expID, KindFinding, 10)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("finding nodes = %v, err = %v", nodes, err)
	}
	if nodes[0].Payload["status"] != FindingStatusLead {
		t.Fatalf("imported finding node payload = %+v, want status %q", nodes[0].Payload, FindingStatusLead)
	}

	goals, err := s.ListNodes(ctx, expID, KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %v, err = %v", goals, err)
	}
	reg := tools.NewRegistry()
	tools.RegisterExplorationTools(reg, s, expID)
	prove, _ := reg.Lookup("prove_goal")
	body, err := json.Marshal(map[string]any{"goal_id": goals[0].ID, "evidence_id": nodes[0].ID, "reason": "the bundle says so"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := prove.Run(ctx, body)
	if err != nil {
		t.Fatalf("prove_goal: %v", err)
	}
	if !r.IsError || !strings.Contains(r.Content, "still a lead") {
		t.Fatalf("prove_goal on an imported lead = %q, want a refusal naming the lead", r.Content)
	}
}
