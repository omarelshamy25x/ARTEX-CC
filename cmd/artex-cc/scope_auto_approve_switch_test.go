package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// Auto-approve belongs to the engagement that opted in, not to whichever one
// switch_engagement made active.
func TestAgentScopeAutoApproveFollowsSwitchEngagement(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	auto, autoExp, err := s.CreateEngagement(ctx, "auto goal", "auto description")
	if err != nil {
		t.Fatal(err)
	}
	held, _, err := s.CreateEngagement(ctx, "held goal", "held description")
	if err != nil {
		t.Fatal(err)
	}
	suffix := time.Now().UnixNano()
	companies := map[int64]string{}
	for _, task := range []int64{auto, held} {
		if _, err := s.AddTaskScope(ctx, task, "root_domain", fmt.Sprintf("own-%d-%d.example", task, suffix), "", "manual"); err != nil {
			t.Fatal(err)
		}
		companies[task] = fmt.Sprintf("switch-co-%d-%d", task, suffix)
		id, err := s.GetOrCreateCompany(ctx, companies[task], "")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := s.AddCompanyScope(ctx, id, []string{fmt.Sprintf("co-own-%d-%d.example", task, suffix)}, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddTaskScope(ctx, task, "company", companies[task], "", "manual"); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyAgentScopeAutoApprove(ctx, s, true, held+1_000_000); err != nil {
		t.Fatalf("missing engagement: %v", err)
	}
	if err := applyAgentScopeAutoApprove(ctx, s, true, auto); err != nil {
		t.Fatal(err)
	}

	reg := tools.NewRegistry()
	tools.RegisterAll(reg, s, auto, autoExp)
	srv := mcpserver.New(reg, mcpserver.WithEngagement(s, auto, autoExp))
	id := 0
	call := func(name string, args map[string]any) string {
		t.Helper()
		id++
		msg, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
		out, _ := json.Marshal(srv.MCPServer().HandleMessage(ctx, msg))
		if strings.Contains(string(out), `"isError":true`) {
			t.Fatalf("%s: %s", name, out)
		}
		return string(out)
	}
	entry := func(task int64, value string) tools.ScopeEntry {
		t.Helper()
		entries, err := s.ListScopeEntries(ctx, task)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Value == value {
				return e
			}
		}
		t.Fatalf("task %d has no scope entry %s", task, value)
		return tools.ScopeEntry{}
	}
	widen := func(task int64, wantAuto bool) {
		t.Helper()
		domain := fmt.Sprintf("wide-%d-%d.example", task, suffix)
		call("add_task_scope", map[string]any{"kind": "root_domain", "value": domain, "reason": "test"})
		line := fmt.Sprintf("co-wide-%d-%d.example", task, suffix)
		call("add_company_scope", map[string]any{"company": companies[task], "scope": line, "reason": "test"})
		for _, v := range []string{domain, line} {
			if e := entry(task, v); e.Pending == wantAuto || e.AutoApproved != wantAuto {
				t.Errorf("task %d entry %s = %+v, want auto_approved %v", task, v, e, wantAuto)
			}
		}
	}

	call("switch_engagement", map[string]any{"task_id": held})
	widen(held, false)
	call("switch_engagement", map[string]any{"task_id": auto})
	widen(auto, true)
}
