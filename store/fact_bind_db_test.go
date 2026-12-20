package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestBindFactRefusesOtherEngagementsFacts(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	taskID, expID := testEngagement(t, s, "bind-fact-scope")
	_, otherExp := testEngagement(t, s, "bind-fact-scope-other")

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES('ex-1',1,'t','GET','/api/me','http://t/api/me',200,'application/json',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head)
		VALUES('ex-1','GET /api/me HTTP/1.1\r\nHost: t\r\n\r\n','HTTP/1.1 200 OK\r\n\r\n{"user": "admin", "role": "superuser"}')`); err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	tools.RegisterTrafficTools(reg, tr, s, taskID, expID, nil)
	tools.RegisterEvidenceTools(reg, evidence.NewStore(t.TempDir()), s, taskID, expID, tools.ExecConfig{}, nil)
	run := func(name string, in map[string]any) tools.Result {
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
			t.Fatal(err)
		}
		return r
	}

	r := run("capture_command_output", map[string]any{"command": `expr 31415926 \* 27182818`})
	if r.IsError {
		t.Fatalf("capture_command_output: %s", r.Content)
	}
	var captured struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &captured); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		tool, evidence, key string
		args                map[string]any
	}{
		{"bind_fact_traffic", `"user": "admin", "role": "superuser"`, tools.FactVerifiedTraffic, map[string]any{"traffic_id": "ex-1"}},
		{"bind_fact_evidence", "853973398759468", tools.FactVerifiedEvidence, map[string]any{"evidence_id": captured.EvidenceID}},
	} {
		fact := func(exp int64) int64 {
			t.Helper()
			id, err := s.AddNode(ctx, exp, KindFact, map[string]any{"summary": "admin session", "evidence": c.evidence, "source": "target_response"}, 5, "confirmed", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		bind := func(id int64) tools.Result {
			t.Helper()
			in := map[string]any{"fact_id": id}
			for k, v := range c.args {
				in[k] = v
			}
			return run(c.tool, in)
		}

		foreign := fact(otherExp)
		for name, id := range map[string]int64{"other engagement": foreign, "missing": foreign + 1_000_000} {
			if r := bind(id); !r.IsError || r.Content != "fact_id must be a fact node" {
				t.Errorf("%s %s fact: IsError = %v, content %q", c.tool, name, r.IsError, r.Content)
			}
		}
		n, err := s.NodeDetail(ctx, foreign)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := n.Payload[c.key]; ok || n.Payload["confidence"] != nil {
			t.Errorf("%s changed the other engagement's fact: %v", c.tool, n.Payload)
		}

		if r := bind(fact(expID)); r.IsError || !strings.Contains(r.Content, "verified against") {
			t.Errorf("%s own fact: IsError = %v, content %q", c.tool, r.IsError, r.Content)
		}
	}
}
