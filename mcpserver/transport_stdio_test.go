package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/mark3labs/mcp-go/server"
)

func TestStdioOverloadReleasesClaims(t *testing.T) {
	t.Parallel()

	started, stopped := make(chan struct{}), make(chan struct{})
	var startOnce, stopOnce sync.Once
	reg := tools.NewRegistry()
	reg.Register(tools.Tool{
		Name:        "block",
		Description: "blocks until the session ends",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(ctx context.Context, _ json.RawMessage) (tools.Result, error) {
			startOnce.Do(func() { close(started) })
			<-ctx.Done()
			stopOnce.Do(func() { close(stopped) })
			return tools.Result{Content: "ok"}, nil
		},
	})

	st := &releaseRecorder{}
	srv := New(reg, WithEngagement(st, 0, 0))
	srv.stdioOpts = []server.StdioOption{
		server.WithWorkerPoolSize(1),
		server.WithQueueSize(1),
	}

	// The rejection slot is freed once its queue-full response is written,
	// so hold those writes until the session ends: otherwise a fast write
	// frees the slot before the next call is read and the input reaches EOF
	// instead of overloading.
	in, w := io.Pipe()
	t.Cleanup(func() { in.Close() })
	done := make(chan error, 1)
	go func() { done <- srv.serveStdio(context.Background(), in, holdQueueFull{stopped}) }()

	call := func(id int) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"block","arguments":{}}}`+"\n", id)
	}
	go func() { _, _ = io.WriteString(w, stdioInitialize+call(2)) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the first call did not start")
	}
	// With the worker busy, call 3 fills the queue, call 4 takes the
	// rejection slot and call 5 finds both full.
	go func() { _, _ = io.WriteString(w, call(3)+call(4)+call(5)) }()

	select {
	case err := <-done:
		if !errors.Is(err, server.ErrStdioServerOverloaded) {
			t.Fatalf("serveStdio returned %v, want ErrStdioServerOverloaded", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serveStdio did not return")
	}

	if got := st.holders(); !slices.Equal(got, []string{stdioSessionID}) {
		t.Errorf("released %v, want the stdio session", got)
	}
}

type holdQueueFull struct{ release <-chan struct{} }

func (h holdQueueFull) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("Tool call queue is full")) {
		<-h.release
	}
	return len(p), nil
}
