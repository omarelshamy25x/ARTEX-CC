package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/redact"
	"github.com/mark3labs/mcp-go/mcp"
)

// displayMaxBody is above the redaction default because whole tool results,
// such as export_engagement, can pass 1 MiB, and a result over the limit is
// withheld rather than shown unmasked.
const displayMaxBody = 64 << 20

// credentialTools hand stored credentials to agents on purpose, so their
// results are never masked.
var credentialTools = map[string]bool{
	"list_task_credentials": true,
	"save_task_credential":  true,
}

// WithMaskCredentials returns an Option that masks stored passwords in tool
// results and the artex://engagement resource (ARTEX_MCP_MASK_CREDENTIALS).
func WithMaskCredentials(on bool) Option {
	return func(s *Server) { s.maskCreds = on }
}

// maskCredentials masks, in every text block of res, each stored password of
// engagement taskID that redact.Distinctive accepts, wherever it appears as a
// whole token. taskID is read first thing in the handler, since
// switch_engagement can change the active engagement while a tool runs.
// switch_engagement's own result describes the engagement named by its
// task_id argument, so that engagement's passwords are masked in it too; the
// active engagement is not read again, since another session may have
// switched since. The credential tools and the password fields of
// export_engagement's credential records are left as they are. When the
// passwords cannot be listed the result is withheld.
func (s *Server) maskCredentials(ctx context.Context, req mcp.CallToolRequest, taskID int64, tool string, res *mcp.CallToolResult) *mcp.CallToolResult {
	if !s.maskCreds || res == nil || credentialTools[tool] {
		return res
	}
	taskIDs := []int64{taskID}
	if tool == "switch_engagement" {
		if to := int64(req.GetInt("task_id", 0)); to > 0 && to != taskID {
			taskIDs = append(taskIDs, to)
		}
	}
	e, err := s.credentialMasker(ctx, taskIDs, tool)
	if err != nil {
		slog.Warn("tool result withheld: stored passwords could not be listed to mask them", "tool", tool, "err", err)
		return mcp.NewToolResultError(redact.SkippedMarker + " tool result withheld: ARTEX_MCP_MASK_CREDENTIALS is on and the stored passwords could not be listed to mask them")
	}
	if e == nil {
		return res
	}
	for i, c := range res.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			tc.Text = maskText(e, tc.Text)
			res.Content[i] = tc
		}
	}
	return res
}

// maskResourceText masks a resource's text as maskCredentials masks a tool
// result, and fails when the passwords cannot be listed.
func (s *Server) maskResourceText(ctx context.Context, taskID int64, text string) (string, error) {
	if !s.maskCreds {
		return text, nil
	}
	e, err := s.credentialMasker(ctx, []int64{taskID}, "")
	if err != nil {
		slog.Warn("resource withheld: stored passwords could not be listed to mask them", "err", err)
		return "", errors.New(redact.SkippedMarker + " resource withheld: ARTEX_MCP_MASK_CREDENTIALS is on and the stored passwords could not be listed to mask them")
	}
	if e == nil {
		return text, nil
	}
	return maskText(e, text), nil
}

// credentialMasker returns nil when there is nothing to mask.
func (s *Server) credentialMasker(ctx context.Context, taskIDs []int64, tool string) (*redact.Engine, error) {
	if s.store == nil {
		return nil, nil
	}
	var passwords []string
	unreadable := 0
	for _, id := range taskIDs {
		if id <= 0 {
			continue
		}
		p, n, err := s.store.CredentialPasswords(ctx, id)
		if err != nil {
			return nil, err
		}
		passwords = append(passwords, p...)
		unreadable += n
	}
	if unreadable > 0 && !s.unreadableSeen.Swap(true) {
		slog.Warn("stored passwords that cannot be decrypted are not masked in tool results", "count", unreadable)
	}
	var values []string
	for _, p := range passwords {
		if redact.Distinctive(p) {
			values = append(values, p)
			values = append(values, jsonEscaped(p)...)
		}
	}
	if len(values) == 0 {
		return nil, nil
	}
	in := []string{string(redact.LocBody), string(redact.LocJSON)}
	rules := []redact.Rule{{ID: "display.credentials", In: in, Values: values, Type: "credential"}}
	if tool == "export_engagement" {
		rules = append(rules, redact.Rule{
			ID:        "display.export_credentials",
			Allow:     true,
			In:        []string{string(redact.LocJSON)},
			JSONPaths: []string{"credentials[*].password"},
		})
	}
	return redact.Compile(rules, redact.Options{MaxBodySize: displayMaxBody})
}

func maskText(e *redact.Engine, text string) string {
	if t := strings.TrimSpace(text); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		if json.Valid([]byte(t)) {
			out, _ := e.JSON([]byte(text))
			return string(out)
		}
	}
	out, _ := e.Text(text)
	return out
}

// jsonEscaped returns the forms p takes inside a JSON string, with and
// without HTML escaping, that differ from p. Tools embed JSON in text results
// (start_intent) and traffic bodies hold JSON-encoded strings, where a
// password such as P<ss&w0rd appears only escaped.
func jsonEscaped(p string) []string {
	var out []string
	for _, html := range []bool{true, false} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		if enc.Encode(p) != nil {
			continue
		}
		s := strings.TrimSuffix(b.String(), "\n")
		s = s[1 : len(s)-1]
		if s != p && (len(out) == 0 || out[0] != s) {
			out = append(out, s)
		}
	}
	return out
}
