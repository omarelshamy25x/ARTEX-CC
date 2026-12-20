package tools

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

// minEvidenceAlnum is the fewest letters and digits a fact's evidence quote
// needs for bind_fact_evidence, and the fewest of them that must not repeat
// an input, so punctuation or echoed text cannot make up its length.
const minEvidenceAlnum = 12

// echoRun is the length, in letters and digits, of the shortest stretch of a
// fact's evidence that counts as repeating an input when an input holds it.
// Text written into a command (echo, printf, a heredoc, a file one command
// writes and a later one reads, a saved evidence file read back, a replayed
// request a target reflects) comes back in its output without anything
// having been observed.
const echoRun = 8

// maxEchoedStretch is the longest contiguous run of repeated letters and
// digits a fact's evidence may hold. Hosts, users and domain names a command
// names and its output repeats are shorter; an echoed claim is a sentence.
const maxEchoedStretch = 32

// maxInputWindows bounds the distinct stretches one input may record, so a
// huge text file cannot exhaust memory or the database.
const maxInputWindows = 1 << 25

// squash keeps only the letters and digits of s, lowercased, so quoting,
// escaping and spacing in an input cannot hide its text.
func squash(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// dropEscapes removes each backslash or percent sign with the character after
// it, so an escape such as printf's \n or a %s directive between two words
// leaves no letter behind.
func dropEscapes(s string) string {
	var b strings.Builder
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			escaped = false
		case r == '\\' || r == '%':
			escaped = true
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// percentDecode decodes each %XX of s, leaving any other percent sign as is.
func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// windowHash is the FNV-1a hash of one stretch, stable across processes so
// stored hashes stay comparable.
func windowHash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// eachWindow calls fn with the hash of every stretch of echoRun runes of s.
func eachWindow(s string, fn func(uint64)) {
	var offs [echoRun + 1]int
	n := 0
	for i := range s {
		if n >= echoRun {
			fn(windowHash(s[offs[(n-echoRun)%len(offs)]:i]))
		}
		offs[n%len(offs)] = i
		n++
	}
	if n >= echoRun {
		fn(windowHash(s[offs[(n-echoRun)%len(offs)]:]))
	}
}

// eachSquashedRun calls fn with each run of s between bytes no text holds
// (invalid UTF-8, control characters other than spacing), squashed. Binary
// data then yields few stretches, while text broken across lines still
// yields the stretches its words make together.
func eachSquashedRun(s string, fn func(string)) {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		switch {
		case r == utf8.RuneError, unicode.IsControl(r) && !unicode.IsSpace(r):
			if b.Len() > 0 {
				fn(b.String())
				b.Reset()
			}
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(unicode.ToLower(r))
		}
	}
	if b.Len() > 0 {
		fn(b.String())
	}
}

// inputWindows is what bind_fact_evidence keeps of text the agent wrote: the
// distinct hashes of its stretches of echoRun letters and digits, as written,
// without escapes and percent-decoded, sorted and big-endian. No stretch runs
// from one text or form into the next.
func inputWindows(texts ...string) ([]byte, error) {
	var hashes []uint64
	add := func(h uint64) {
		hashes = append(hashes, h)
		if len(hashes) == cap(hashes) && len(hashes) >= 1<<20 {
			slices.Sort(hashes)
			hashes = slices.Compact(hashes)
			if len(hashes) > cap(hashes)/2 {
				hashes = slices.Grow(hashes, cap(hashes))
			}
		}
	}
	for _, t := range texts {
		for _, form := range []string{t, dropEscapes(t), percentDecode(t)} {
			eachSquashedRun(form, func(run string) { eachWindow(run, add) })
			if len(hashes) > maxInputWindows {
				slices.Sort(hashes)
				if hashes = slices.Compact(hashes); len(hashes) > maxInputWindows {
					return nil, fmt.Errorf("it holds more than %d distinct stretches of text", maxInputWindows)
				}
			}
		}
	}
	slices.Sort(hashes)
	hashes = slices.Compact(hashes)
	out := make([]byte, 8*len(hashes))
	for i, h := range hashes {
		binary.BigEndian.PutUint64(out[8*i:], h)
	}
	return out, nil
}

// holdsWindow reports whether windows, as inputWindows encodes them, holds h.
func holdsWindow(windows []byte, h uint64) bool {
	n := len(windows) / 8
	i := sort.Search(n, func(i int) bool { return binary.BigEndian.Uint64(windows[8*i:]) >= h })
	return i < n && binary.BigEndian.Uint64(windows[8*i:]) == h
}

// echoCover marks the letters and digits of a fact's evidence that lie in a
// stretch of echoRun or more that an input also holds.
type echoCover struct {
	starts  map[uint64][]int
	covered []bool
}

func newEchoCover(evidence string) *echoCover {
	ev := squash(evidence)
	c := &echoCover{starts: map[uint64][]int{}, covered: make([]bool, utf8.RuneCountInString(ev))}
	i := 0
	eachWindow(ev, func(h uint64) {
		c.starts[h] = append(c.starts[h], i)
		i++
	})
	return c
}

// scan marks what an input's windows cover. A stretch found once is not
// looked for again.
func (c *echoCover) scan(windows []byte) {
	for h, starts := range c.starts {
		if !holdsWindow(windows, h) {
			continue
		}
		for _, s := range starts {
			for j := s; j < s+echoRun; j++ {
				c.covered[j] = true
			}
		}
		delete(c.starts, h)
	}
}

// echoed says why the evidence counts as repeating inputs, or returns "" when
// it does not: fewer than minEvidenceAlnum of its letters and digits are its
// own, more than half of them repeat an input, or maxEchoedStretch of them in
// a row do.
func (c *echoCover) echoed() string {
	covered, run, longest := 0, 0, 0
	for _, v := range c.covered {
		if !v {
			run = 0
			continue
		}
		covered++
		run++
		longest = max(longest, run)
	}
	total := len(c.covered)
	switch {
	case total-covered < minEvidenceAlnum || 2*covered > total:
		return fmt.Sprintf("%d of its %d letters and digits repeat text written into a command, saved evidence or a replayed request", covered, total)
	case longest >= maxEchoedStretch:
		return fmt.Sprintf("%d letters and digits in a row of it repeat text written into a command, saved evidence or a replayed request", longest)
	}
	return ""
}

// stripANSI removes CSI and OSC terminal escape sequences from s, so colored
// tool output matches the plain text a fact quotes.
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != 0x1b || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '[':
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			i = j
		case ']':
			j := i + 2
			for j < len(s) && s[j] != 0x07 && (s[j] != 0x1b || j+1 >= len(s) || s[j+1] != '\\') {
				j++
			}
			if j < len(s) && s[j] == 0x1b {
				j++
			}
			i = j
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func makeBindFactEvidence(es *evidence.Store, store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "bind_fact_evidence",
		Category: CategoryExploration,
		Description: "Verify a fact against captured command output so it can prove a goal, for protocols the recording proxy does not see (SSH, SMB, LDAP). " +
			"Run the command with capture_command_output (finding_id may be omitted), quote its output exactly in record_fact's evidence, then call this with the evidence_id. " +
			"The server reads the output capture_command_output recorded in this engagement, refuses a file changed since, and checks that the fact's evidence line appears in the output " +
			"(case, whitespace and terminal color codes ignored; at least " + fmt.Sprint(minEvidenceAlnum) + " letters and digits). " +
			"Text written by the agent is not an observation, so the evidence is compared with every command and description captured, every file saved with save_evidence " +
			"and every URL, header and body traffic_replay was given, in any engagement up to the end of that capture, ignoring case, spacing, quoting and backslash and percent escapes: " +
			"letters and digits in a stretch of " + fmt.Sprint(echoRun) + " or more that one of them holds count as repeated, and the fact is refused when more than half of its letters and digits repeat, " +
			"fewer than " + fmt.Sprint(minEvidenceAlnum) + " do not, or " + fmt.Sprint(maxEchoedStretch) + " in a row do. Quote output lines the target produced, not ones repeating the command's hosts, users or arguments. " +
			"Files written outside ARTEX (your own shell or editor) are not seen, and the check holds only when captured commands cannot read ARTEX's data directory or database, " +
			"as when they run as an unprivileged executor user (serve as root on Linux, as in Docker); otherwise a command could read the fact's own text back out of them. " +
			"A verified fact therefore does not prove where its text came from. " +
			"On a match the fact is marked verified, and a tool_output or target_response fact with no confidence becomes observed.",
		Schema: obj(map[string]any{
			"fact_id":     intp("fact node id"),
			"evidence_id": str("evidence_id capture_command_output returned for the command whose output the fact's evidence quotes"),
		}, "fact_id", "evidence_id"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				FactID     json.RawMessage `json:"fact_id"`
				EvidenceID string          `json:"evidence_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			factID := pid(a.FactID)
			evidenceID := strings.TrimSpace(a.EvidenceID)
			if factID <= 0 || evidenceID == "" {
				return errResult("fact_id and evidence_id are required"), nil
			}
			node, err := store.ExplorationNode(ctx, explorationID, factID)
			if err != nil || node == nil || node.Kind != KindFact {
				return errResult("fact_id must be a fact node"), nil
			}
			quote, _ := node.Payload["evidence"].(string)
			if len([]rune(squash(quote))) < minEvidenceAlnum {
				return errResult(fmt.Sprintf("fact %d needs an evidence line of at least %d letters and digits quoted from the command's output; record a new fact with one", factID, minEvidenceAlnum)), nil
			}
			capture, err := store.CommandCapture(ctx, taskID, evidenceID)
			if err != nil {
				return errResult("bind_fact_evidence failed: " + err.Error()), nil
			}
			if capture == nil || es == nil {
				return errResult(fmt.Sprintf("evidence %q is not output capture_command_output recorded in this engagement", evidenceID)), nil
			}
			output, err := capturedOutput(ctx, es, capture)
			if err != nil {
				return errResult(fmt.Sprintf("evidence %s: %s", evidenceID, err.Error())), nil
			}
			if !strings.Contains(normalizeQuote(stripANSI(output)), normalizeQuote(quote)) {
				return errResult(fmt.Sprintf("fact %d not verified: its evidence does not appear in the output of evidence %s", factID, evidenceID)), nil
			}
			cover := newEchoCover(quote)
			if err := store.EachCaptureInput(ctx, capture.FinishedAt, cover.scan); err != nil {
				return errResult("bind_fact_evidence failed: " + err.Error()), nil
			}
			if why := cover.echoed(); why != "" {
				return errResult(fmt.Sprintf("fact %d not verified: %s, and text written into a command is not an observation; "+
					"quote output lines the target produced rather than ones repeating a command, or prove the goal with a finding", factID, why)), nil
			}
			merge, observed := verifiedFields(node, FactVerifiedEvidence, evidenceID)
			if err := store.UpdateNodeFields(ctx, explorationID, factID, "", merge); err != nil {
				return errResult("bind_fact_evidence failed: " + err.Error()), nil
			}
			return textResult(verifiedMessage(factID, "the output of evidence "+evidenceID, observed)), nil
		},
	}
}

// capturedOutput reads a capture's command output from its evidence file,
// refusing a file whose content no longer has the hash recorded at capture.
// captureHeaderLimit bounds how much of an evidence file is read for the
// header capture_command_output writes ahead of the output.
const captureHeaderLimit = 4096

// captureHeader reads the header capture_command_output wrote ahead of a
// capture's output: the command, its exit code and its description.
func captureHeader(ctx context.Context, es *evidence.Store, c *CommandCapture) (string, error) {
	rc, err := es.Read(ctx, c.EvidenceID)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	limit := c.OutputOffset
	if limit <= 0 || limit > captureHeaderLimit {
		limit = captureHeaderLimit
	}
	data, err := io.ReadAll(io.LimitReader(rc, limit))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// CaptureExitCode reads the exit code out of the header capture_command_output
// wrote into an evidence file. It reports false for a file the tool did not
// write, so a capture whose exit code cannot be read shows none rather than 0.
func CaptureExitCode(header string) (int, bool) {
	for _, line := range strings.Split(header, "\n") {
		rest, ok := strings.CutPrefix(line, "# exit_code: ")
		if !ok {
			continue
		}
		code, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil {
			return 0, false
		}
		return code, true
	}
	return 0, false
}

func capturedOutput(ctx context.Context, es *evidence.Store, c *CommandCapture) (string, error) {
	rc, err := es.Read(ctx, c.EvidenceID)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != c.SHA256 || int64(len(data)) < c.OutputOffset {
		return "", fmt.Errorf("the file changed after capture_command_output saved it")
	}
	return string(data[c.OutputOffset:]), nil
}
