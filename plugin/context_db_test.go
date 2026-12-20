package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestInvocation_DeletedEngagementRefusedDB(t *testing.T) {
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

	taskID, expID, err := s.CreateEngagement(ctx, "plugin deleted goal", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTaskScope(ctx, taskID, "root_domain", "plugin-deleted.example", "contract", "manual"); err != nil {
		t.Fatal(err)
	}
	emptyID, emptyExpID, err := s.CreateEngagement(ctx, "plugin empty scope goal", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteEngagement(context.Background(), emptyID) })

	active, activeExp := taskID, expID
	activeFn := func() (int64, int64, *tools.Registry) { return active, activeExp, tools.NewRegistry() }
	contextFn := EngagementContext(s, activeFn, "/data", nil)
	run := func() (string, error) {
		t.Helper()
		tool, read := registerCapture(t, contextFn)
		_, err := tool.Run(t.Context(), json.RawMessage(`{}`))
		return read(), err
	}

	got, err := run()
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, fmt.Sprintf(`{
		"tool": "run",
		"input": {},
		"config": {
			"engagement": {"id": %d, "exploration_id": %d, "name": "plugin deleted goal"},
			"in_scope": [{"kind": "root_domain", "value": "plugin-deleted.example", "reason": "contract"}],
			"data_dir": "/data"
		}
	}`, taskID, expID))

	active, activeExp = emptyID, emptyExpID
	got, err = run()
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, fmt.Sprintf(`{
		"tool": "run",
		"input": {},
		"config": {
			"engagement": {"id": %d, "exploration_id": %d, "name": "plugin empty scope goal"},
			"in_scope": [],
			"data_dir": "/data"
		}
	}`, emptyID, emptyExpID))

	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	active, activeExp = taskID, expID
	got, err = run()
	want := fmt.Sprintf("engagement %d does not exist", taskID)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if got != "" {
		t.Errorf("plugin ran for a deleted engagement with %s", got)
	}

	active, activeExp = 0, 0
	got, err = run()
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, `{
		"tool": "run",
		"input": {},
		"config": {
			"engagement": {"id": 0, "exploration_id": 0, "name": ""},
			"in_scope": [],
			"data_dir": "/data"
		}
	}`)
}
