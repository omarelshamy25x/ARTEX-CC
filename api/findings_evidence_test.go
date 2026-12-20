package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// TestFindingDetailShowsCaptureBindings_Store: the finding detail lists the
// captures bound to it, with the command each was recorded from, and leaves an
// evidence file saved any other way without one.
func TestFindingDetailShowsCaptureBindings_Store(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx := context.Background()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	taskID, expID, err := s.CreateEngagement(ctx, "api-evidence goal", "api-evidence description")
	if err != nil {
		t.Fatal(err)
	}
	findingID, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: "any user's record is readable",
	})
	if err != nil {
		t.Fatal(err)
	}

	captured := fmt.Sprintf("ev-api-capture-%d", findingID)
	captureID, err := s.StartCommandCapture(ctx, taskID, "id", "reproduced the match over ssh", []byte{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCommandCapture(ctx, captureID, captured, "sha", 10); err != nil {
		t.Fatal(err)
	}
	saved := fmt.Sprintf("ev-api-saved-%d", findingID)
	for i, evidenceID := range []string{captured, saved} {
		if err := s.BindFindingEvidence(ctx, taskID, findingID, evidenceID, "proof", i); err != nil {
			t.Fatalf("BindFindingEvidence %s: %v", evidenceID, err)
		}
	}

	h := New(s, nil, taskID, expID).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/findings/%d", findingID), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Bindings []map[string]any `json:"evidence_bindings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if len(body.Bindings) != 2 {
		t.Fatalf("evidence_bindings = %v, want both captures", body.Bindings)
	}
	if got := body.Bindings[0]["evidence_id"]; got != captured {
		t.Fatalf("first binding = %v, want %s", got, captured)
	}
	if got := body.Bindings[0]["capture_command"]; got != "id" {
		t.Errorf("capture_command = %v, want the command the capture ran", got)
	}
	if _, ok := body.Bindings[1]["capture_command"]; ok {
		t.Errorf("a saved evidence file has no capture command, got %v", body.Bindings[1]["capture_command"])
	}
}
