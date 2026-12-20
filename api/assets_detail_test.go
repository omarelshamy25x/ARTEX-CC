package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestHandleAssetDetail_OtherEngagement_Store(t *testing.T) {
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
	taskID, expID, err := s.CreateEngagement(ctx, "api-asset-detail goal", "api-asset-detail description")
	if err != nil {
		t.Fatal(err)
	}
	otherTask, _, err := s.CreateEngagement(ctx, "api-asset-detail other goal", "api-asset-detail other description")
	if err != nil {
		t.Fatal(err)
	}
	add := func(task int64, domain string) int64 {
		t.Helper()
		id, err := s.InsertAsset(ctx, task, tools.AssetInput{Type: "root_domain", Domain: domain})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	own, other := add(taskID, "api-asset-detail-own.example"), add(otherTask, "api-asset-detail-other.example")

	h := New(s, nil, taskID, expID).Handler()
	get := func(id int64) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/assets/%d", id), nil))
		return rec
	}

	foreign, missing := get(other), get(other+1_000_000)
	if foreign.Code != http.StatusNotFound || foreign.Code != missing.Code || foreign.Body.String() != missing.Body.String() {
		t.Errorf("other engagement's asset: %d %s; missing asset: %d %s", foreign.Code, foreign.Body, missing.Code, missing.Body)
	}
	if rec := get(own); rec.Code != http.StatusOK {
		t.Errorf("own asset: %d %s", rec.Code, rec.Body)
	}
}
