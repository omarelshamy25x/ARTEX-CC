package store

import (
	"context"
	"io/fs"
	"reflect"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

var usersLocation = tools.FindingLocation{Method: "GET", Path: "/api/users/{id}", Parameter: "id"}

var usersLocationJSON = map[string]any{"method": "GET", "path": "/api/users/{id}", "parameter": "id"}

func addLocated(t *testing.T, s *Store, taskID, expID int64, summary string, loc tools.FindingLocation) (int64, int64) {
	t.Helper()
	id, nodeID, err := s.AddFinding(context.Background(), tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: summary, Location: loc,
	})
	if err != nil {
		t.Fatalf("AddFinding %s: %v", summary, err)
	}
	return id, nodeID
}

func nodeLocation(t *testing.T, s *Store, nodeID int64) any {
	t.Helper()
	n, err := s.NodeDetail(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return n.Payload["location"]
}

func TestFindingLocationShownDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-location-shown")

	located, locatedNode := addLocated(t, s, taskID, expID, "located", usersLocation)
	bare, bareNode := addLocated(t, s, taskID, expID, "bare", tools.FindingLocation{})

	list, err := s.ListFindings(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	report, err := s.ListFindingsForReport(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	dupes, err := s.FindPotentialDuplicates(ctx, expID, "idor", "high", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || len(report) != 2 || len(dupes) != 2 {
		t.Fatalf("got %d listed, %d for the report, %d possible duplicates, want 2 each", len(list), len(report), len(dupes))
	}
	want := map[int64]tools.FindingLocation{located: usersLocation, bare: {}}
	for i := range 2 {
		if got := list[i].Location; got != want[list[i].ID] {
			t.Errorf("ListFindings %d location = %+v", list[i].ID, got)
		}
		if got := report[i].Location; got != want[report[i].ID] {
			t.Errorf("ListFindingsForReport %d location = %+v", report[i].ID, got)
		}
		if got := dupes[i].Location; got != want[dupes[i].ID] {
			t.Errorf("FindPotentialDuplicates %d location = %+v", dupes[i].ID, got)
		}
	}
	if f, err := s.GetFinding(located); err != nil || f.Location != usersLocation {
		t.Errorf("GetFinding location = %+v, %v", f, err)
	}

	if got := nodeLocation(t, s, locatedNode); !reflect.DeepEqual(got, usersLocationJSON) {
		t.Errorf("node payload location = %v, want %v", got, usersLocationJSON)
	}
	if got := nodeLocation(t, s, bareNode); got != nil {
		t.Errorf("node payload of a finding without a location has %v", got)
	}
	ov, err := s.GraphOverview(ctx, expID)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, m := range ov.FindingList {
		if m["id"] == locatedNode {
			listed = true
			if !reflect.DeepEqual(m["location"], usersLocationJSON) {
				t.Errorf("graph_overview finding_list entry %v lacks the location", m)
			}
		}
	}
	if !listed {
		t.Errorf("graph_overview finding_list %v lacks node %d", ov.FindingList, locatedNode)
	}

	changes, err := s.ListChanges(ctx, expID, taskID, tools.ChangeCursor{At: time.Unix(0, 0)}, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range changes {
		if c.Kind != "finding" {
			continue
		}
		seen++
		loc, ok := c.Fields["location"]
		switch c.Fields["id"] {
		case located:
			if loc != usersLocation {
				t.Errorf("list_changes location = %v, want %+v", loc, usersLocation)
			}
		case bare:
			if ok {
				t.Errorf("list_changes finding without a location has %v", loc)
			}
		}
	}
	if seen != 2 {
		t.Errorf("list_changes has %d findings, want 2", seen)
	}
}

func TestMergeCopiesLocationToPrimaryNodeDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-location-merge")

	primary, primaryNode := addLocated(t, s, taskID, expID, "primary", tools.FindingLocation{})
	secondary, err := addFingerprinted(t, s, taskID, expID, 0, "fp-loc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.MergeFindings(ctx, taskID, primary, []int64{secondary}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	want := map[string]any{"method": "GET", "path": "/api/users/{id}", "parameter": "id", "operation": "user"}
	if got := nodeLocation(t, s, primaryNode); !reflect.DeepEqual(got, want) {
		t.Errorf("primary node location = %v, want %v", got, want)
	}
}

func TestImportFillsFindingNodeLocationDB(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-location-import")
	addLocated(t, s, taskID, expID, "located", usersLocation)

	export, err := s.ExportEngagementData(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	stripped := 0
	for _, n := range export.Nodes {
		if p, ok := n["payload"].(map[string]any); ok && p["location"] != nil {
			delete(p, "location")
			stripped++
		}
	}
	if stripped != 1 {
		t.Fatalf("exported %d finding nodes with a location, want 1", stripped)
	}
	_, newExpID, err := s.ImportEngagementData(ctx, export)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.ListFindings(ctx, newExpID)
	if err != nil || len(list) != 1 {
		t.Fatalf("imported findings %v, %v", list, err)
	}
	if got := nodeLocation(t, s, list[0].NodeID); !reflect.DeepEqual(got, usersLocationJSON) {
		t.Errorf("imported node location = %v, want %v", got, usersLocationJSON)
	}
}

// Not parallel: the migration rewrites finding nodes across the whole database.
func TestMigrationFindingNodeLocation(t *testing.T) {
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "finding-location-migration")
	_, located := addLocated(t, s, taskID, expID, "located", usersLocation)
	_, bare := addLocated(t, s, taskID, expID, "bare", tools.FindingLocation{})
	if _, err := s.ExecContext(ctx, `UPDATE exploration_nodes SET payload = payload - 'location' WHERE id = $1`, located); err != nil {
		t.Fatal(err)
	}

	sqlText, err := fs.ReadFile(migrationsFS(), "0016_finding_node_location.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.ExecContext(ctx, string(sqlText)); err != nil {
			t.Fatal(err)
		}
	}
	if got := nodeLocation(t, s, located); !reflect.DeepEqual(got, usersLocationJSON) {
		t.Errorf("migrated node location = %v, want %v", got, usersLocationJSON)
	}
	if got := nodeLocation(t, s, bare); got != nil {
		t.Errorf("migration gave a finding without a location %v", got)
	}
}
