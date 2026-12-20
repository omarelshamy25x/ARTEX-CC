package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestHandleDismissFinding_OtherEngagement_Store(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-dismiss goal", "api-dismiss description")
	if err != nil {
		t.Fatal(err)
	}
	otherTask, otherExp, err := s.CreateEngagement(ctx, "api-dismiss other goal", "api-dismiss other description")
	if err != nil {
		t.Fatal(err)
	}
	add := func(task, exp int64) int64 {
		t.Helper()
		id, _, err := s.AddFinding(ctx, tools.FindingInput{TaskID: task, ExplorationID: exp, VulnClass: "idor", Severity: "high", Summary: "idor"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	own, other := add(taskID, expID), add(otherTask, otherExp)

	h := New(s, nil, taskID, expID).Handler()
	dismiss := func(id int64) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/findings/%d/dismiss", id), strings.NewReader(`{"reason":"false positive"}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	foreign, missing := dismiss(other), dismiss(other+1_000_000)
	if foreign.Code != http.StatusNotFound || foreign.Code != missing.Code || foreign.Body.String() != missing.Body.String() {
		t.Errorf("other engagement's finding: %d %s; missing finding: %d %s", foreign.Code, foreign.Body, missing.Code, missing.Body)
	}
	if f, err := s.GetFinding(other); err != nil || f.Dismissed {
		t.Errorf("other engagement's finding = %+v, %v", f, err)
	}

	if rec := dismiss(own); rec.Code != http.StatusOK {
		t.Errorf("own finding: %d %s", rec.Code, rec.Body)
	}
	if f, err := s.GetFinding(own); err != nil || !f.Dismissed {
		t.Errorf("own finding = %+v, %v", f, err)
	}
}
