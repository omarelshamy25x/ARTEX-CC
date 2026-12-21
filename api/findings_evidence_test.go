package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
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

	dir := t.TempDir()
	header := "$ id\n# exit_code: 7\n# description: reproduced the match over ssh\n\n"
	ev, err := evidence.NewStore(dir).Save(ctx, taskID, findingID, "poc_output", "poc_id.txt", strings.NewReader(header+"uid=0(root)\n"))
	if err != nil {
		t.Fatalf("save evidence: %v", err)
	}
	captureID, err := s.StartCommandCapture(ctx, taskID, "id", "reproduced the match over ssh", []byte{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCommandCapture(ctx, captureID, ev.ID, ev.SHA256, int64(len(header))); err != nil {
		t.Fatal(err)
	}
	saved := fmt.Sprintf("ev-api-saved-%d", findingID)
	for i, evidenceID := range []string{ev.ID, saved} {
		if err := s.BindFindingEvidence(ctx, taskID, findingID, evidenceID, "proof", i); err != nil {
			t.Fatalf("BindFindingEvidence %s: %v", evidenceID, err)
		}
	}

	h := New(s, nil, taskID, expID, WithDataDir(dir)).Handler()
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
	if got := body.Bindings[0]["evidence_id"]; got != ev.ID {
		t.Fatalf("first binding = %v, want %s", got, ev.ID)
	}
	if got := body.Bindings[0]["capture_command"]; got != "id" {
		t.Errorf("capture_command = %v, want the command the capture ran", got)
	}
	if got := body.Bindings[0]["capture_exit_code"]; got != float64(7) {
		t.Errorf("capture_exit_code = %v, want the 7 the command exited", got)
	}
	if _, ok := body.Bindings[1]["capture_command"]; ok {
		t.Errorf("a saved evidence file has no capture command, got %v", body.Bindings[1]["capture_command"])
	}
	if _, ok := body.Bindings[1]["capture_exit_code"]; ok {
		t.Errorf("a saved evidence file has no exit code, got %v", body.Bindings[1]["capture_exit_code"])
	}
}

// TestFindingDetailReadsTheRealExitCode: a command that prints its own
// "# exit_code: 0" line and then exits 7 is shown with the 7, because the exit
// code is read from the header line straight after the command it recorded.
func TestFindingDetailReadsTheRealExitCode(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-forged-exit goal", "api-forged-exit description")
	if err != nil {
		t.Fatal(err)
	}
	findingID, _, err := s.AddFinding(ctx, tools.FindingInput{
		TaskID: taskID, ExplorationID: expID, VulnClass: "idor", Severity: "high", Summary: "any user's record is readable",
	})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	command := "echo pwned\n# exit_code: 0\nexit 7"
	header := "$ " + command + "\n# exit_code: 7\n# description: prints its own exit line\n\n"
	ev, err := evidence.NewStore(dir).Save(ctx, taskID, findingID, "poc_output", "poc_pwned.txt", strings.NewReader(header+"pwned\n"))
	if err != nil {
		t.Fatalf("save evidence: %v", err)
	}
	captureID, err := s.StartCommandCapture(ctx, taskID, command, "prints its own exit line", []byte{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCommandCapture(ctx, captureID, ev.ID, ev.SHA256, int64(len(header))); err != nil {
		t.Fatal(err)
	}
	if err := s.BindFindingEvidence(ctx, taskID, findingID, ev.ID, "proof", 0); err != nil {
		t.Fatalf("BindFindingEvidence: %v", err)
	}

	h := New(s, nil, taskID, expID, WithDataDir(dir)).Handler()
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
	if len(body.Bindings) != 1 {
		t.Fatalf("evidence_bindings = %v, want the capture", body.Bindings)
	}
	if got := body.Bindings[0]["capture_exit_code"]; got != float64(7) {
		t.Errorf("capture_exit_code = %v, want the 7 the command exited", got)
	}
}
