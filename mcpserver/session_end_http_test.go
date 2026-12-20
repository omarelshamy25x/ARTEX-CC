package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/identity"
	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/mark3labs/mcp-go/server"
)

func startReleasingServer(t *testing.T, st tools.Store, dataDir string, opts ...server.StreamableHTTPOption) (string, *mcpserver.Server) {
	t.Helper()
	reg := tools.NewRegistry()
	tools.RegisterIntentTools(reg, st, 1)
	srv := mcpserver.New(reg, mcpserver.WithEngagement(st, 0, 0))
	signer, err := identity.NewSigner(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.IdentityMiddleware(signer)(srv.ReleaseOnSessionEnd(srv.StreamableHTTP(opts...))))
	t.Cleanup(ts.Close)
	return ts.URL + "/mcp", srv
}

func deleteSession(t *testing.T, url, sid string, h http.Header) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Mcp-Session-Id", sid)
	for k, v := range h {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func claimLive(st *claimStore, id int64) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.claims[id].ExpiresAt.After(time.Now())
}

func TestSessionDeleteReleasesItsClaims(t *testing.T) {
	t.Parallel()
	st := newIntentStore(10, 11)
	url, _ := startReleasingServer(t, st, t.TempDir())
	a, b := legacyInit(t, url, nil), legacyInit(t, url, nil)
	if out, isErr := legacyTool(t, url, a, nil, "start_intent", map[string]any{"node_id": 10}); isErr {
		t.Fatalf("claim: %s", out)
	}
	if out, isErr := legacyTool(t, url, b, nil, "start_intent", map[string]any{"node_id": 11}); isErr {
		t.Fatalf("claim: %s", out)
	}

	if code := deleteSession(t, url, a, nil); code != http.StatusOK {
		t.Fatalf("DELETE: HTTP %d", code)
	}
	if got := st.releasedHolders(); !slices.Equal(got, []string{a}) {
		t.Errorf("released %v, want only the ended session", got)
	}
	if claimLive(st, 10) || !claimLive(st, 11) {
		t.Errorf("claims live after the DELETE: 10 %v, 11 %v; want only 11", claimLive(st, 10), claimLive(st, 11))
	}

	deleteSession(t, url, a, nil)
	deleteSession(t, url, "not-a-session", nil)
	if got := st.releasedHolders(); len(got) != 1 {
		t.Errorf("released %v after DELETEs of an ended and an unknown session", got)
	}
}

func TestDeletedSessionIsRejected(t *testing.T) {
	t.Parallel()
	st := newIntentStore(10, 11)
	url, _ := startReleasingServer(t, st, t.TempDir())
	a, b := legacyInit(t, url, nil), legacyInit(t, url, nil)
	if out, isErr := legacyTool(t, url, a, nil, "start_intent", map[string]any{"node_id": 10}); isErr {
		t.Fatalf("claim: %s", out)
	}
	if code := deleteSession(t, url, a, nil); code != http.StatusOK {
		t.Fatalf("DELETE: HTTP %d", code)
	}

	for _, method := range []string{"tools/list", "tools/call"} {
		resp := postLegacy(t, url, a, nil, method, map[string]any{"name": "start_intent", "arguments": map[string]any{"node_id": 11}})
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s with the ended session: HTTP %d, want 404", method, resp.StatusCode)
		}
	}
	if got := st.owner(11); got != "" {
		t.Errorf("the ended session claimed intent 11 as %q", got)
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Mcp-Session-Id", a)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET with the ended session: HTTP %d, want 404", resp.StatusCode)
	}
	if code := deleteSession(t, url, a, nil); code != http.StatusNotFound {
		t.Errorf("second DELETE: HTTP %d, want 404", code)
	}

	if out, isErr := legacyTool(t, url, b, nil, "start_intent", map[string]any{"node_id": 11}); isErr {
		t.Errorf("another session after the DELETE: %s", out)
	}
}

func TestRefusedSessionDeleteKeepsClaims(t *testing.T) {
	t.Parallel()
	st := newIntentStore(10)
	url, _ := startReleasingServer(t, st, t.TempDir(), server.WithSessionIdManager(&refusingSessions{}))
	sid := legacyInit(t, url, nil)
	if out, isErr := legacyTool(t, url, sid, nil, "start_intent", map[string]any{"node_id": 10}); isErr {
		t.Fatalf("claim: %s", out)
	}
	if code := deleteSession(t, url, sid, nil); code == http.StatusOK {
		t.Fatalf("DELETE was not refused")
	}
	if got := st.releasedHolders(); len(got) != 0 || !claimLive(st, 10) {
		t.Errorf("a refused DELETE released %v", got)
	}
	if out, isErr := legacyTool(t, url, sid, nil, "start_intent", map[string]any{"node_id": 10}); isErr {
		t.Errorf("the session after a refused DELETE: %s", out)
	}
}

func TestSessionDeleteReleasesAnIdentityNoOneElseUses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	st := newIntentStore(10, 11)
	url, _ := startReleasingServer(t, st, dir)
	alice := identityHeader(issue(t, dir, "alice"))

	first := legacyInit(t, url, alice)
	if out, isErr := legacyTool(t, url, first, alice, "start_intent", map[string]any{"node_id": 10}); isErr {
		t.Fatalf("claim: %s", out)
	}
	second := legacyInit(t, url, alice)

	deleteSession(t, url, first, nil)
	if got := st.releasedHolders(); !slices.Equal(got, []string{first}) {
		t.Errorf("released %v while another session uses alice, want only the session", got)
	}
	if !claimLive(st, 10) {
		t.Error("alice's claim was released while her other session is live")
	}

	deleteSession(t, url, second, nil)
	if got := st.releasedHolders(); !slices.Equal(got, []string{first, second, "id:alice"}) {
		t.Errorf("released %v, want alice released with her last session", got)
	}
	if claimLive(st, 10) {
		t.Error("alice's claim is still live after her last session ended")
	}
}

func TestSessionDeleteKeepsAnIdentityASessionlessClientUses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	st := newIntentStore(10, 11)
	url, _ := startReleasingServer(t, st, dir)
	alice := identityHeader(issue(t, dir, "alice"))

	sid := legacyInit(t, url, alice)
	if out, isErr := modernTool(t, url, alice, "start_intent", map[string]any{"node_id": 11}); isErr {
		t.Fatalf("sessionless claim: %s", out)
	}
	deleteSession(t, url, sid, nil)
	if got := st.releasedHolders(); !slices.Equal(got, []string{sid}) {
		t.Errorf("released %v while a sessionless client uses alice, want only the session", got)
	}
	if !claimLive(st, 11) {
		t.Error("the sessionless client's claim was released")
	}
}

func TestSessionEndsWithoutDeleteKeepClaims(t *testing.T) {
	t.Parallel()
	st := newIntentStore(10)
	url, srv := startReleasingServer(t, st, t.TempDir(), server.WithSessionIdleTTL(50*time.Millisecond))
	sid := legacyInit(t, url, nil)
	if out, isErr := legacyTool(t, url, sid, nil, "start_intent", map[string]any{"node_id": 10}); isErr {
		t.Fatalf("claim: %s", out)
	}
	for deadline := time.Now().Add(5 * time.Second); srv.Sessions().Get(sid) != nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the idle session was not swept")
		}
	}
	if got := st.releasedHolders(); len(got) != 0 || !claimLive(st, 10) {
		t.Errorf("an idle session's end released %v", got)
	}
}

// blockingClaimStore holds the first ClaimIntent until proceed is closed,
// signaling on started once it is waiting, so a test can let a session DELETE
// complete while a start_intent sits in flight.
type blockingClaimStore struct {
	*claimStore
	started chan struct{}
	proceed chan struct{}
	once    sync.Once
}

func (b *blockingClaimStore) ClaimIntent(ctx context.Context, explorationID, id int64, owner string, lease time.Duration) (*tools.IntentClaim, error) {
	b.once.Do(func() {
		close(b.started)
		<-b.proceed
	})
	return b.claimStore.ClaimIntent(ctx, explorationID, id, owner, lease)
}

func TestInFlightClaimReleasedWhenSessionEnds(t *testing.T) {
	t.Parallel()
	base := newIntentStore(10)
	st := &blockingClaimStore{claimStore: base, started: make(chan struct{}), proceed: make(chan struct{})}
	url, _ := startReleasingServer(t, st, t.TempDir())
	a := legacyInit(t, url, nil)

	errc := make(chan error, 1)
	go func() {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "start_intent", "arguments": map[string]any{"node_id": 10}}})
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			errc <- err
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Session-Id", a)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			errc <- err
			return
		}
		resp.Body.Close()
		errc <- nil
	}()

	<-st.started
	if code := deleteSession(t, url, a, nil); code != http.StatusOK {
		t.Fatalf("DELETE: HTTP %d", code)
	}
	close(st.proceed)
	if err := <-errc; err != nil {
		t.Fatalf("in-flight start_intent: %v", err)
	}

	if claimLive(base, 10) {
		t.Error("the in-flight claim survived the session's end")
	}
}
