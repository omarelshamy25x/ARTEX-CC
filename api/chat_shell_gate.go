package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/hostname"
	"github.com/google/uuid"
)

// Workspace is where a Bash command runs: relative paths resolve against
// Cwd, and Root is the conversation's workspace, its executor's home. The
// zero value resolves against the server's own directory. With Drop, the
// gate opens, stats and lists files only as the conversation's executor, UID
// and GID, and does none of these when it has no executor ids. Proxies are
// the host:port addresses of the recording proxy and the SOCKS5 listener,
// which a command may name without them counting as targets.
type Workspace struct {
	Root     string
	Cwd      string
	Drop     bool
	UID, GID int
	Proxies  []string
}

// commandWorkspace is conversation id's workspace, with cwd, the directory
// the hook reports the command runs in, when it is inside it. It fails when
// id is no conversation id, the workspace cannot be resolved, or under Drop
// the conversation has no executor ids, so the gate denies the command
// rather than check it without its scripts and config files.
func (r *Runner) commandWorkspace(id, cwd string) (Workspace, error) {
	ws := Workspace{Drop: r.shell.Drop, Proxies: r.proxy.Listeners}
	if u, err := uuid.Parse(id); err != nil || u.String() != id {
		return ws, errors.New("not a conversation id")
	}
	if ws.Drop {
		if ws.UID, ws.GID = r.execIDsOf(id); ws.UID <= 0 || ws.GID <= 0 {
			return ws, errNoExecutor
		}
	}
	root, err := filepath.EvalSymlinks(filepath.Join(r.dataDir, chatWorkspacesDir, id))
	if err != nil {
		return ws, err
	}
	ws.Root, ws.Cwd = root, root
	if cwd != "" {
		if c, err := filepath.EvalSymlinks(cwd); err == nil && within(c, root) {
			ws.Cwd = c
		}
	}
	return ws, nil
}

func (ws Workspace) path(p string) string {
	if filepath.IsAbs(p) || ws.Cwd == "" {
		return p
	}
	return filepath.Join(ws.Cwd, p)
}

func within(p, root string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// segment is a simple command: its words, with brace lists and sequences
// expanded, each redirection operator a word of its own and each command or
// process substitution written as substMarker; heredocs, the bodies of its
// << redirections in order; feed, the index of the segment a pipe feeds it
// the output of, -1 for none or pipeGroup for a group's, such as (a; b) | c;
// subst, set when one of its words held a substitution; limited, set when
// the brace expansions of its command line went past maxBraceWords or
// maxBraceText, or a word with one held a quoted brace or comma, which the
// gate does not tell apart; substs, the ranges of segments its
// substitutions hold; raw, the text of each of its words as written,
// quotes and expansions included, one per word before brace expansion and
// with a redirection operator and the word joined to it as one; and flags,
// what the shell does to each word's text, wordExpands, wordSplits and
// wordGlobs, ORed over the words that hold the same text.
type segment struct {
	words    []string
	heredocs []string
	feed     int
	subst    bool
	limited  bool
	substs   [][2]int
	raw      []string
	flags    map[string]uint8
}

// The word flags: wordExpands for a word with an expansion or substitution
// outside single quotes, which the shell replaces; wordSplits for one
// outside any quotes, whose result the shell also splits into words and
// matches against file names; and wordGlobs for an unquoted, unescaped *,
// ? or [.
const (
	wordExpands uint8 = 1 << iota
	wordSplits
	wordGlobs
)

const pipeGroup = -2

// substMarker stands in a word for a command or process substitution, whose
// commands are segments of their own.
const substMarker = "$()"

// maxSegments bounds how many simple commands one command line, script or
// heredoc body may hold.
const maxSegments = 16384

var (
	errUnbalanced   = errors.New("a quote, substitution, expansion or heredoc is left open")
	errManySegments = errors.New("too many commands")
)

// gateCache keeps, for one command's check, the command lines it parsed and
// whether each command line readsStdin read runs something that reads
// standard input, so a line nested in many places is read once. A nil
// cache keeps nothing.
type gateCache struct {
	ctx    context.Context
	parses map[parseKey]parsed
	stdin  map[parseKey]bool
}

type parseKey struct {
	text string
	flag bool
}

type parsed struct {
	segs []segment
	err  error
}

func newGateCache() *gateCache {
	return &gateCache{ctx: context.Background(), parses: map[parseKey]parsed{}, stdin: map[parseKey]bool{}}
}

// parse is parsePipeline(text, literal), parsed once.
func (gc *gateCache) parse(text string, literal bool) ([]segment, error) {
	if gc == nil {
		return parsePipeline(text, literal)
	}
	key := parseKey{text, literal}
	if p, ok := gc.parses[key]; ok {
		return p.segs, p.err
	}
	segs, err := parseUntil(gc.ctx, text, literal)
	gc.parses[key] = parsed{segs, err}
	return segs, err
}

// shellSegments is the words of the simple commands of shellPipeline(cmd).
func shellSegments(cmd string) [][]string {
	var out [][]string
	segs, _ := shellPipeline(cmd)
	for _, seg := range segs {
		out = append(out, seg.words)
	}
	return out
}

// shellPipeline splits cmd into its simple commands. It understands quotes,
// $'...' escapes, backslashes, comments, unquoted brace expansion, ${...}
// parameter expansions, $((...)), ((...)) and $[...] arithmetic, case
// patterns, redirections and the separators ; & | ( ) and newlines, which
// is enough to find each command's name and arguments and what a pipe feeds
// it; it expands nothing else. A $( or ` command substitution, or a <( or
// >( process substitution, is a segment of its own, and the command it sits
// in goes on after it. A heredoc's body is no command line: a quoted one is
// skipped, and an unquoted one is read only for the substitutions the shell
// expands in it, whose commands run. It returns errUnbalanced when a quote,
// substitution, expansion or heredoc is left open, and errManySegments,
// with the segments so far, past maxSegments.
func shellPipeline(cmd string) ([]segment, error) {
	return parsePipeline(cmd, false)
}

// parsePipeline is shellPipeline; with literal, as for literalText, it
// reads no case patterns, so no text is dropped as one.
func parsePipeline(cmd string, literal bool) ([]segment, error) {
	return parseUntil(context.Background(), cmd, literal)
}

// parseUntil is parsePipeline, stopping as if past maxSegments once ctx
// ends, checked every 4 KiB of text and heredoc body.
func parseUntil(ctx context.Context, cmd string, literal bool) ([]segment, error) {
	cmd = joinLines(cmd)
	var segs []segment
	var segHeredocs [][]int
	var words, raws []string
	var hds []int
	var segFlags map[string]uint8
	var wflags uint8
	i, start := 0, -1
	cur := &strings.Builder{}
	inWord, brace, litBrace, quoted := false, false, false, false
	litVars := 0
	feed, subst, limited := -1, false, false
	braced := 0
	unbalanced, many := false, false
	// open holds the quotes, substitutions, subshells and expansions still
	// open, innermost last: " for a double quote, $ for $(, ` for a
	// backtick, e for a backtick escaped inside one, ( for a subshell in a
	// substitution, { for an unquoted ${, p for a ${ in double quotes, a
	// for arithmetic in (( and [ for $[. depth holds, for each a and [, how
	// many parentheses or brackets inside it are open. outer holds the
	// command each open substitution sits in.
	var open []byte
	var depth []int
	// cases holds the state of each case command open in the current
	// substitution, innermost last: i until its in, p while reading a
	// pattern and c while reading the commands after one.
	var cases []byte
	type frame struct {
		words                           []string
		hds                             []int
		cur                             *strings.Builder
		inWord, brace, litBrace, quoted bool
		litVars                         int
		feed                            int
		subst                           bool
		limited                         bool
		cases                           []byte
		substs                          [][2]int
		start                           int
		raws                            []string
		rawStart                        int
		segFlags                        map[string]uint8
		wflags                          uint8
	}
	var outer []frame
	var substs [][2]int
	bodyScan, steps := 0, 0
	// A << redirection's delimiter is the word after it; its body starts
	// after the next newline. bodies holds each heredoc's text, pending the
	// heredocs whose body is still to come, and queue the bodies the parser
	// reads next, from start to end, then skipping to next, past the
	// delimiter line. While it reads one, hdEnd is the body's end, hdOpen
	// how many substitutions were open at its start and hdQuoted whether its
	// delimiter was quoted.
	type heredoc struct {
		id     int
		delim  string
		strip  bool
		quoted bool
	}
	type body struct {
		end, next int
		quoted    bool
	}
	var bodies []string
	var pending []heredoc
	var queue []body
	delimNext := 0
	hdEnd, hdNext, hdOpen, hdQuoted := -1, 0, 0, false
	inner := func() byte {
		if len(open) == 0 {
			return 0
		}
		return open[len(open)-1]
	}
	push := func(c byte) {
		open = append(open, c)
		if c == 'a' || c == '[' {
			depth = append(depth, 0)
		}
	}
	pop := func() {
		if c := inner(); c == 'a' || c == '[' {
			depth = depth[:len(depth)-1]
		}
		open = open[:len(open)-1]
	}
	caseState := func() byte {
		if len(cases) == 0 {
			return 0
		}
		return cases[len(cases)-1]
	}
	// lit notes a quoted brace or comma in the last len(t) bytes of the
	// word, past those of a ${...} parameter, which braceSplit skips too.
	lit := func(t string) {
		w := cur.String()
		for k := len(w) - len(t); k < len(w); k++ {
			switch {
			case w[k] == '{' && k > 0 && w[k-1] == '$':
				litVars++
			case w[k] == '}' && litVars > 0:
				litVars--
			case w[k] == '{' || w[k] == '}' || w[k] == ',' && litVars == 0:
				litBrace = true
			}
		}
	}
	// begin notes where the raw word at cmd[i] starts, if none has, and
	// endRaw ends it at cmd[end].
	begin := func() {
		if start < 0 {
			start = i
		}
	}
	endRaw := func(end int) {
		if start >= 0 {
			raws = append(raws, cmd[start:end])
			start = -1
		}
	}
	reserved := func() bool {
		for _, w := range words {
			if !slices.Contains([]string{"if", "elif", "then", "else", "while", "until", "do", "{", "!"}, w) {
				return false
			}
		}
		return true
	}
	note := func(w string) {
		if segFlags == nil {
			segFlags = map[string]uint8{}
		}
		segFlags[w] |= wflags
	}
	endWord := func() {
		if !inWord {
			return
		}
		w := cur.String()
		switch {
		case delimNext > 0:
			pending = append(pending, heredoc{len(bodies), w, delimNext == 2, quoted})
			hds = append(hds, len(bodies))
			bodies = append(bodies, "")
			words = append(words, w)
			delimNext = 0
		case !literal && !quoted && !brace && caseState() == 'i' && w == "in":
			words, raws, start = nil, nil, -1
			cases[len(cases)-1] = 'p'
		case !literal && !quoted && !brace && caseState() != 0 && caseState() != 'i' && w == "esac" && len(words) == 0:
			cases = cases[:len(cases)-1]
		case !literal && !quoted && !brace && w == "case" && caseState() != 'p' && reserved():
			words = append(words, w)
			cases = append(cases, 'i')
		case brace && !(assignWord.MatchString(w) && !slices.ContainsFunc(words, func(x string) bool { return !assignWord.MatchString(x) })):
			// bash expands no braces in an assignment before the command.
			ws, ok := braceExpand(w, maxBraceWords-braced)
			braced += len(ws)
			for _, x := range ws {
				words = append(words, urlForm(x))
				note(words[len(words)-1])
			}
			limited = limited || !ok || litBrace
		default:
			words = append(words, urlForm(w))
			note(words[len(words)-1])
		}
		cur.Reset()
		inWord, brace, litBrace, quoted, litVars, wflags = false, false, false, false, 0, 0
	}
	endSeg := func() {
		endWord()
		endRaw(i)
		if len(words) > 0 {
			segs = append(segs, segment{words: words, feed: feed, subst: subst, limited: limited, substs: substs, raw: raws, flags: segFlags})
			segHeredocs = append(segHeredocs, hds)
			words, hds, feed, subst, limited, substs = nil, nil, -1, false, false, nil
			many = len(segs) > maxSegments
		}
		raws, segFlags = nil, nil
	}
	openSub := func(c byte) {
		outer = append(outer, frame{words, hds, cur, inWord, brace, litBrace, quoted, litVars, feed, subst, limited, cases, substs, len(segs), raws, start, segFlags, wflags})
		words, hds, inWord, brace, litBrace, quoted, litVars = nil, nil, false, false, false, false, 0
		feed, subst, limited, cases, substs = -1, false, false, nil, nil
		raws, start, segFlags, wflags = nil, -1, nil, 0
		cur = &strings.Builder{}
		push(c)
	}
	closeSub := func() {
		endSeg()
		f := outer[len(outer)-1]
		outer = outer[:len(outer)-1]
		pop()
		words, hds, brace, litBrace, quoted, litVars = f.words, f.hds, f.brace, f.litBrace, f.quoted, f.litVars
		feed, subst, limited, cases = f.feed, true, f.limited, f.cases
		raws, start, segFlags, wflags = f.raws, f.rawStart, f.segFlags, f.wflags
		substs = append(f.substs, [2]int{f.start, len(segs)})
		cur = f.cur
		cur.WriteString(substMarker)
		inWord = true
	}
	startsExpansion := func(i int) bool {
		return cmd[i] == '$' && i+1 < len(cmd) && strings.IndexByte("({[", cmd[i+1]) >= 0
	}
	// expansion opens the substitution or expansion a $ at cmd[i] starts,
	// as startsExpansion reports, with dq set inside double quotes, and
	// returns the index of its last byte.
	expansion := func(i int, dq bool) int {
		wflags |= wordExpands
		if !dq && cmd[i+1] != '[' && !strings.HasPrefix(cmd[i+1:], "((") {
			wflags |= wordSplits
		}
		switch {
		case strings.HasPrefix(cmd[i+1:], "(("):
			cur.WriteString("$((")
			inWord = true
			push('a')
			return i + 2
		case cmd[i+1] == '(':
			openSub('$')
			return i + 1
		case cmd[i+1] == '{':
			cur.WriteString("${")
			inWord = true
			if dq {
				push('p')
			} else {
				push('{')
			}
			return i + 1
		case cmd[i+1] == '[':
			cur.WriteString("$[")
			inWord = true
			push('[')
		}
		return i + 1
	}
	// readBodies finds the bodies of the pending heredocs, which start at
	// cmd[i]. In an unquoted one, as in bash, a backslash before a newline
	// joins the lines before the delimiter is looked for.
	readBodies := func(i int) {
		for _, h := range pending {
			start, end := i, len(cmd)
			for i < len(cmd) {
				steps++
				n := strings.IndexByte(cmd[i:], '\n')
				if n < 0 {
					n = len(cmd) - i
				}
				if bodyScan += 1 + n; bodyScan > 4*len(cmd)+4096 || steps&4095 == 0 && ctx.Err() != nil {
					many = true
					break
				}
				lineEnd := i
				var line strings.Builder
				for {
					e := strings.IndexByte(cmd[lineEnd:], '\n')
					if e < 0 {
						line.WriteString(cmd[lineEnd:])
						lineEnd = len(cmd)
						break
					}
					part := cmd[lineEnd : lineEnd+e]
					lineEnd += e
					if h.quoted || (len(part)-len(strings.TrimRight(part, `\`)))%2 == 0 {
						line.WriteString(part)
						break
					}
					line.WriteString(part[:len(part)-1])
					lineEnd++
				}
				l := line.String()
				if h.strip {
					l = strings.TrimLeft(l, "\t")
				}
				if l == h.delim {
					end = i
					i = min(lineEnd+1, len(cmd))
					break
				}
				i = min(lineEnd+1, len(cmd))
			}
			if end == len(cmd) {
				i = len(cmd)
				unbalanced = true
			}
			bodies[h.id] = cmd[start:end]
			queue = append(queue, body{end, i, h.quoted})
		}
		pending = nil
	}
	for ; i < len(cmd) && !many; i++ {
		if steps++; steps&4095 == 0 && ctx.Err() != nil {
			many = true
			break
		}
		for hdEnd >= 0 && i >= hdEnd {
			if i > hdEnd || len(open) != hdOpen {
				unbalanced = true
				hdEnd, queue = -1, nil
				break
			}
			// What a body leaves at its own level is text, not a command.
			words, hds, subst, limited, raws, start = nil, nil, false, false, nil, -1
			cur.Reset()
			inWord, brace, litBrace, quoted, litVars, wflags = false, false, false, false, 0, 0
			i, hdEnd = hdNext, -1
			if len(queue) > 0 {
				hdEnd, hdNext, hdQuoted = queue[0].end, queue[0].next, queue[0].quoted
				queue = queue[1:]
			}
		}
		if i >= len(cmd) {
			break
		}
		c := cmd[i]
		if hdEnd >= 0 && len(open) == hdOpen {
			switch {
			case hdQuoted:
				i = hdEnd - 1
			case c == '\\':
				i++
			case c == '`':
				openSub('`')
			case startsExpansion(i):
				i = expansion(i, true)
			}
			continue
		}
		switch inner() {
		case '"':
			switch {
			case c == '"':
				pop()
				inWord = true
			case c == '\\' && i+1 < len(cmd) && strings.IndexByte("$`\"\\\n", cmd[i+1]) >= 0:
				i++
				if cmd[i] != '\n' {
					cur.WriteByte(cmd[i])
					inWord = true
				}
			case c == '`':
				wflags |= wordExpands
				openSub('`')
			case startsExpansion(i):
				i = expansion(i, true)
			default:
				if c == '$' && paramAt(cmd, i+1) {
					wflags |= wordExpands
				}
				cur.WriteByte(c)
				lit(cmd[i : i+1])
				inWord = true
			}
			continue
		case '{', 'p', 'a', '[':
			in := inner()
			inWord = true
			switch {
			case c == '\\' && i+1 < len(cmd):
				i++
				cur.WriteByte(cmd[i])
			case c == '\'' && in == '{':
				j := strings.IndexByte(cmd[i+1:], '\'')
				if j < 0 {
					j = len(cmd) - i - 1
					unbalanced = true
				}
				cur.WriteString(cmd[i+1 : i+1+j])
				i += j + 1
			case c == '"':
				push('"')
			case c == '`':
				openSub('`')
			case startsExpansion(i):
				i = expansion(i, in == 'p')
			case c == '}' && (in == '{' || in == 'p'):
				cur.WriteByte(c)
				pop()
			case c == '(' && in == 'a', c == '[' && in == '[':
				cur.WriteByte(c)
				depth[len(depth)-1]++
			case c == ']' && in == '[':
				cur.WriteByte(c)
				if depth[len(depth)-1] == 0 {
					pop()
				} else {
					depth[len(depth)-1]--
				}
			case c == ')' && in == 'a':
				cur.WriteByte(c)
				switch {
				case depth[len(depth)-1] > 0:
					depth[len(depth)-1]--
				case i+1 < len(cmd) && cmd[i+1] == ')':
					cur.WriteByte(')')
					i++
					pop()
				default:
					// bash rereads such text as a subshell, which the gate
					// does not.
					unbalanced = true
					pop()
				}
			default:
				cur.WriteByte(c)
			}
			continue
		}
		if !literal && caseState() == 'p' && c == ')' && !quoted && cur.String() == "esac" {
			endWord()
		}
		if !literal && caseState() == 'p' {
			switch {
			case c == ')':
				words, raws, start = nil, nil, -1
				cur.Reset()
				inWord, brace, litBrace, quoted, litVars, wflags = false, false, false, false, 0, 0
				cases[len(cases)-1] = 'c'
				continue
			case c == '(' && !inWord, c == '|':
				continue
			}
		}
		switch {
		case c == '#' && !inWord:
			if j := strings.IndexByte(cmd[i:], '\n'); j >= 0 {
				i += j - 1
			} else {
				i = len(cmd)
			}
		case c == '\'':
			begin()
			inWord, quoted = true, true
			j := strings.IndexByte(cmd[i+1:], '\'')
			if j < 0 {
				j = len(cmd) - i - 1
				unbalanced = true
			}
			cur.WriteString(cmd[i+1 : i+1+j])
			lit(cmd[i+1 : i+1+j])
			i += j + 1
		case c == '$' && i+1 < len(cmd) && cmd[i+1] == '\'':
			begin()
			inWord, quoted = true, true
			n := cur.Len()
			i = ansiCString(cmd, i+2, cur)
			unbalanced = unbalanced || i == len(cmd)
			lit(cur.String()[n:])
		case c == '"', c == '$' && i+1 < len(cmd) && cmd[i+1] == '"':
			begin()
			inWord, quoted = true, true
			if c == '$' {
				i++
			}
			push('"')
		case c == ')' && inner() == '$', c == '`' && inner() == '`':
			closeSub()
		case c == '\\' && i+1 < len(cmd) && cmd[i+1] == '`' && (inner() == '`' || inner() == 'e'):
			i++
			if inner() == 'e' {
				closeSub()
			} else {
				begin()
				openSub('e')
			}
		case c == ')' && inner() == '(':
			endSeg()
			pop()
		case c == '`':
			begin()
			wflags |= wordExpands | wordSplits
			openSub('`')
		case (c == '<' || c == '>') && i+1 < len(cmd) && cmd[i+1] == '(':
			begin()
			wflags |= wordExpands
			openSub('$')
			if c == '>' {
				feed = pipeGroup
			}
			i++
		case startsExpansion(i):
			begin()
			i = expansion(i, false)
		case c == '(' && i+1 < len(cmd) && cmd[i+1] == '(' && !inWord && (len(words) == 0 || slices.Equal(words, []string{"for"})):
			begin()
			cur.WriteString("((")
			inWord = true
			push('a')
			i++
		case c == '(' && len(open) > 0:
			endSeg()
			push('(')
		case c == '\\' && i+1 < len(cmd):
			if cmd[i+1] != '\n' {
				begin()
			}
			i++
			if cmd[i] != '\n' {
				cur.WriteByte(cmd[i])
				lit(cmd[i : i+1])
				inWord, quoted = true, true
			}
		case c == ' ' || c == '\t':
			endWord()
			endRaw(i)
		case c == '<' || c == '>' || c == '&' && i+1 < len(cmd) && cmd[i+1] == '>':
			fd := ""
			if inWord && !quoted && !brace && strings.Trim(cur.String(), "0123456789") == "" {
				fd = cur.String()
				cur.Reset()
				inWord = false
			}
			// A redirection starts a raw word of its own, unless what comes
			// right before it is the descriptor it names.
			if start >= 0 && strings.Trim(cmd[start:i], "0123456789") != "" {
				endRaw(i)
			}
			begin()
			endWord()
			op := redirectOp(cmd[i:])
			words = append(words, fd+op)
			i += len(op) - 1
			if op == "<<" || op == "<<-" {
				delimNext = len(op) - 1
			}
		case c == '|':
			piped := inWord || len(words) > 0
			endSeg()
			switch {
			case i+1 < len(cmd) && cmd[i+1] == '|':
				i++
				feed = -1
			case piped:
				feed = len(segs) - 1
			default:
				feed = pipeGroup
			}
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				i++
			}
		case c == '(' || c == ')':
			endSeg()
		case strings.IndexByte(";&\n", c) >= 0:
			endSeg()
			feed = -1
			if c == ';' && caseState() == 'c' && i+1 < len(cmd) && (cmd[i+1] == ';' || cmd[i+1] == '&') {
				i++
				if cmd[i] == ';' && i+1 < len(cmd) && cmd[i+1] == '&' {
					i++
				}
				cases[len(cases)-1] = 'p'
			}
			if c == '\n' && len(pending) > 0 {
				readBodies(i + 1)
				hdEnd, hdNext, hdOpen, hdQuoted = queue[0].end, queue[0].next, len(open), queue[0].quoted
				queue = queue[1:]
			}
		default:
			begin()
			switch {
			case c == '$' && paramAt(cmd, i+1):
				wflags |= wordExpands | wordSplits
			case c == '*' || c == '?' || c == '[':
				wflags |= wordGlobs
			}
			brace = brace || c == '{' && (cur.Len() == 0 || !strings.HasSuffix(cur.String(), "$"))
			cur.WriteByte(c)
			inWord = true
		}
	}
	i = min(i, len(cmd))
	unbalanced = unbalanced || len(open) > 0 || len(pending) > 0 || hdEnd >= 0 && hdEnd < len(cmd)
	for len(outer) > 0 {
		for inner() != '$' && inner() != '`' && inner() != 'e' {
			pop()
		}
		closeSub()
	}
	endSeg()
	for k, ids := range segHeredocs {
		for _, id := range ids {
			segs[k].heredocs = append(segs[k].heredocs, bodies[id])
		}
	}
	switch {
	case many:
		return segs, errManySegments
	case unbalanced:
		return segs, errUnbalanced
	}
	return segs, nil
}

// paramAt reports whether cmd[i], after a $, starts a parameter the shell
// expands: a name, a digit or a special parameter, past any line
// continuations, which the shell removes first.
func paramAt(cmd string, i int) bool {
	for strings.HasPrefix(cmd[i:], "\\\n") {
		i += 2
	}
	if i >= len(cmd) {
		return false
	}
	c := cmd[i]
	return c == '_' || isAlpha(c) || c >= '0' && c <= '9' || strings.IndexByte("@*#?$!-", c) >= 0
}

// joinLines is cmd with each line continuation, a backslash before a
// newline, removed, as bash removes it before reading the rest, so that
// $\<newline>( still starts a substitution. It stays in single quotes,
// $'...' strings and comments. A quoted heredoc's body loses its
// continuations too, which can only leave the heredoc open.
func joinLines(cmd string) string {
	if !strings.Contains(cmd, "\\\n") {
		return cmd
	}
	var b strings.Builder
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case quote == 'a':
			if c == '\\' && i+1 < len(cmd) {
				b.WriteByte(c)
				i++
				c = cmd[i]
			} else if c == '\'' {
				quote = 0
			}
		case c == '\\' && i+1 < len(cmd):
			if cmd[i+1] == '\n' {
				i++
				continue
			}
			b.WriteByte(c)
			i++
			c = cmd[i]
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '$' && i+1 < len(cmd) && cmd[i+1] == '\'':
			quote = 'a'
			b.WriteByte(c)
			i++
			c = cmd[i]
		case c == '#' && (i == 0 || strings.IndexByte(" \t\n;&|()<>", cmd[i-1]) >= 0):
			j := strings.IndexByte(cmd[i:], '\n')
			if j < 0 {
				j = len(cmd) - i
			}
			b.WriteString(cmd[i : i+j])
			i += j - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// redirectOp is the redirection operator s starts with.
func redirectOp(s string) string {
	for _, op := range []string{"<<<", "<<-", "<<", "<>", "<&", "<", ">>", ">&", ">|", ">", "&>>", "&>"} {
		if strings.HasPrefix(s, op) {
			return op
		}
	}
	return s[:1]
}

// maxBraceWords bounds how many words the brace expansions in one command
// line make, and maxBraceText how much text one word's expansion builds.
const (
	maxBraceWords = 1024
	maxBraceText  = 1 << 20
)

// braceExpand expands the brace lists, as in a{b,c}d, and sequences, as in
// {1..3} or {a..e}, in w as bash does, into at most limit words; ok is false
// past that or past maxBraceText, with the words so far.
func braceExpand(w string, limit int) (words []string, ok bool) {
	text := 0
	var expand func(w string) bool
	expand = func(w string) bool {
		if text += len(w); text > maxBraceText {
			return false
		}
		pre, alts, post, found := braceSplit(w)
		if !found {
			if len(words) >= limit {
				return false
			}
			words = append(words, w)
			return true
		}
		if alts == nil {
			return false
		}
		for _, a := range alts {
			if !expand(pre + a + post) {
				return false
			}
		}
		return true
	}
	ok = expand(w)
	if len(words) == 0 {
		words = []string{w}
	}
	return words, ok
}

// braceSplit finds the first brace expression in w: the text before it, its
// alternatives, nil for a sequence longer than maxBraceWords, and the text
// after it.
func braceSplit(w string) (pre string, alts []string, post string, found bool) {
	type open struct {
		at     int
		commas []int
	}
	var stack []open
	first, last := open{at: -1}, 0
	for j := 0; j < len(w); j++ {
		switch w[j] {
		case '{':
			stack = append(stack, open{at: j})
		case ',':
			if len(stack) > 0 {
				stack[len(stack)-1].commas = append(stack[len(stack)-1].commas, j)
			}
		case '}':
			if len(stack) == 0 {
				continue
			}
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if o.at > 0 && w[o.at-1] == '$' || first.at >= 0 && first.at < o.at {
				continue
			}
			if o.commas != nil {
				first, last = o, j
				continue
			}
			if j-o.at <= 64 {
				if _, ok := braceSequence(w[o.at+1 : j]); ok {
					first, last = o, j
				}
			}
		}
	}
	if first.at < 0 {
		return "", nil, "", false
	}
	if first.commas == nil {
		seq, _ := braceSequence(w[first.at+1 : last])
		return w[:first.at], seq, w[last+1:], true
	}
	start := first.at + 1
	for _, c := range first.commas {
		alts = append(alts, w[start:c])
		start = c + 1
	}
	return w[:first.at], append(alts, w[start:last]), w[last+1:], true
}

// braceSequence expands x..y or x..y..step, of integers or of single
// letters, and is false for anything else; the words are nil past
// maxBraceWords.
func braceSequence(s string) ([]string, bool) {
	parts := strings.Split(s, "..")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, false
	}
	step := 1
	if len(parts) == 3 {
		n, err := strconv.Atoi(parts[2])
		if err != nil {
			return nil, false
		}
		step = max(n, -n, 1)
	}
	from, err1 := strconv.Atoi(parts[0])
	to, err2 := strconv.Atoi(parts[1])
	letters := len(parts[0]) == 1 && len(parts[1]) == 1 && isAlpha(parts[0][0]) && isAlpha(parts[1][0])
	switch {
	case letters:
		from, to = int(parts[0][0]), int(parts[1][0])
	case err1 != nil || err2 != nil:
		return nil, false
	}
	if max(from, -from, to, -to) > 1<<30 || max(to-from, from-to)/step >= maxBraceWords {
		return nil, true
	}
	width := 0
	if !letters && (zeroPadded(parts[0]) || zeroPadded(parts[1])) {
		width = max(len(parts[0]), len(parts[1]))
	}
	dir := 1
	if to < from {
		dir = -1
	}
	var out []string
	for n := from; (n-to)*dir <= 0; n += dir * step {
		if letters {
			out = append(out, string(rune(n)))
		} else {
			out = append(out, fmt.Sprintf("%0*d", width, n))
		}
	}
	return out, true
}

func zeroPadded(n string) bool {
	n = strings.TrimPrefix(n, "-")
	return len(n) > 1 && n[0] == '0'
}

func isAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// globNames are the programs whose arguments the gate reads, which a
// program word that is a glob pattern, such as /usr/bin/nm?p, may run.
var globNames = func() []string {
	names := []string{"eval", "echo", "printf", "cat", "su", "runuser", "script", "flock", "watch", "find", "parallel", "tmux", "screen", "expect", "python", "python2", "python3", "pypy", "pypy3"}
	for _, w := range commandWrappers {
		if isAlpha(w[0]) && !slices.Contains([]string{"if", "elif", "then", "else", "while", "until", "do"}, w) {
			names = append(names, w)
		}
	}
	names = append(names, shells...)
	for n := range interpreters {
		names = append(names, n)
	}
	for n := range hostTools {
		names = append(names, n)
	}
	slices.Sort(names)
	return slices.Compact(names)
}()

// commandNames are the programs prog may run: its base name, or, when that
// is a glob pattern, each of globNames it matches, all of them when it has
// a bracket form path.Match reads otherwise than bash, such as [[:alpha:]]
// or []a]. A [ that closes no bracket expression, as in the [ and [[
// commands, is literal.
func commandNames(prog string) []string {
	name := filepath.Base(prog)
	if !strings.ContainsAny(name, "*?[") {
		return []string{name}
	}
	if !strings.ContainsAny(name, "*?") && !bracketClosed(name) {
		return []string{name}
	}
	if v, ok := globMatches.Load(name); ok {
		return v.([]string)
	}
	out := globMatch(name)
	if len(name) <= maxGlobMemoLen && globMemoSize.Add(1) <= maxGlobMemo {
		globMatches.Store(name, out)
	}
	return out
}

// globMatches remembers, for up to maxGlobMemo glob patterns of at most
// maxGlobMemoLen bytes, the globNames each matches, which never change.
var (
	globMatches  sync.Map
	globMemoSize atomic.Int64
)

const (
	maxGlobMemo    = 4096
	maxGlobMemoLen = 256
)

// globMatch is the globNames the glob pattern name matches.
func globMatch(name string) []string {
	name = strings.ReplaceAll(name, "[!", "[^")
	if strings.Contains(name, "[:") || strings.Contains(name, "[=") || strings.Contains(name, "[.") {
		return globNames
	}
	var out []string
	for _, n := range globNames {
		ok, err := path.Match(name, n)
		if err != nil {
			return globNames
		}
		if ok {
			out = append(out, n)
		}
	}
	return out
}

// bracketClosed reports whether a [ in name starts a bracket expression, as
// bash reads one: a ] closes it past its first character, or past a leading
// ! or ^. Without one, as in [ or [[, bash takes the [ literally.
func bracketClosed(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] != '[' {
			continue
		}
		j := i + 1
		if j < len(name) && (name[j] == '!' || name[j] == '^') {
			j++
		}
		if j < len(name) && name[j] == ']' {
			j++
		}
		if strings.IndexByte(name[j:], ']') >= 0 {
			return true
		}
	}
	return false
}

// wrapped is the command prog runs as a wrapper such as sudo, when prog is
// a glob pattern that names a wrapper as well as other programs, which is
// how simpleCommand reads it, so both readings get checked.
func wrapped(prog string, args []string) []string {
	if !strings.ContainsAny(filepath.Base(prog), "*?[") || !hasName(prog, commandWrappers...) {
		return nil
	}
	return args
}

func hasName(prog string, names ...string) bool {
	if name := filepath.Base(prog); !strings.ContainsAny(name, "*?[") {
		return slices.Contains(names, name)
	}
	return slices.ContainsFunc(commandNames(prog), func(n string) bool { return slices.Contains(names, n) })
}

// ansiCString writes the text of a $'...' string whose body starts at
// cmd[i] to b, with its backslash escapes decoded as bash does, and returns
// the index of its closing quote.
func ansiCString(cmd string, i int, b *strings.Builder) int {
	for ; i < len(cmd) && cmd[i] != '\''; i++ {
		if cmd[i] == '\\' && i+1 < len(cmd) {
			i = escape(cmd, i, false, b)
			continue
		}
		b.WriteByte(cmd[i])
	}
	return i
}

// unescape is s with its backslash escapes decoded as echo -e and printf's
// %b do; stop is set at a \c, where they write nothing more.
func unescape(s string) (text string, stop bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == 'c' {
				return b.String(), true
			}
			i = escape(s, i, true, &b)
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), false
}

// escape writes the text of the backslash escape at s[i] to b and returns
// the index of its last byte. An octal escape is \nnn, as in $'...' and
// printf's format, or with echo, \0nnn, as echo -e reads it.
func escape(s string, i int, echo bool, b *strings.Builder) int {
	i++
	c := s[i]
	if j := strings.IndexByte(`abefnrtvE`, c); j >= 0 {
		b.WriteByte("\a\b\x1b\f\n\r\t\v\x1b"[j])
		return i
	}
	base, digits, set := 16, 0, "0123456789abcdefABCDEF"
	switch c {
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	case '0', '1', '2', '3', '4', '5', '6', '7':
		base, digits, set = 8, 3, "01234567"
		switch {
		case !echo:
			i--
		case c != '0':
			b.WriteByte('\\')
			b.WriteByte(c)
			return i
		}
	case 'c':
		if i+1 < len(s) {
			i++
			b.WriteByte(s[i] & 0x1f)
		}
		return i
	case '\\', '\'', '"', '?':
		b.WriteByte(c)
		return i
	default:
		b.WriteByte('\\')
		b.WriteByte(c)
		return i
	}
	j := i + 1
	for j < len(s) && j-i <= digits && strings.IndexByte(set, s[j]) >= 0 {
		j++
	}
	if j == i+1 {
		if echo && c == '0' {
			b.WriteByte(0)
			return i
		}
		b.WriteByte('\\')
		b.WriteByte(c)
		return i
	}
	v, _ := strconv.ParseUint(s[i+1:j], base, 32)
	if c == 'u' || c == 'U' {
		b.WriteRune(rune(v))
	} else {
		b.WriteByte(byte(v))
	}
	return j - 1
}

var (
	assignWord   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	redirectWord = regexp.MustCompile(`^[0-9]*(<<<|<<-|<<|<>|<&|<|>>|>&|>\||>|&>>|&>)`)
)

// wrapperValues lists the programs that run the command after their own
// options, and the shell reserved words that can start a segment, each with
// its options that take a value; short options combine getopt style, and a
// unique prefix of a long option names it, as getopt_long reads it. env -S
// takes a command line split into words, as env splits it. wrapperLongs are
// each wrapper's long options that take no value, wrapperOperands is how
// many operands come between a wrapper's options and its command, such as
// timeout's duration, and wrapperAttach are the options that make one act
// on running processes instead, so that it runs no command. shellWrappers
// run a shell when no command follows.
var (
	wrapperValues = map[string][]string{
		"sudo": {
			"-a", "-C", "-c", "-D", "-g", "-h", "-p", "-R", "-r", "-T", "-t", "-U", "-u", "--auth-type", "--close-from",
			"--chdir", "--group", "--host", "--login-class", "--other-user", "--prompt", "--chroot", "--role", "--type",
			"--command-timeout", "--user",
		},
		"doas":         {"-a", "-C", "-u"},
		"env":          {"-u", "-C", "-a", "-S", "--unset", "--chdir", "--argv0", "--split-string"},
		"nohup":        nil,
		"exec":         {"-a"},
		"time":         {"-f", "-o", "--format", "--output"},
		"command":      nil,
		"builtin":      nil,
		"nice":         {"-n", "--adjustment"},
		"timeout":      {"-k", "-s", "--kill-after", "--signal"},
		"stdbuf":       {"-i", "-o", "-e", "--input", "--output", "--error"},
		"proxychains":  {"-f"},
		"proxychains4": {"-f"},
		"xargs":        {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"},
		"setsid":       nil,
		"busybox":      nil,
		"ionice":       {"-c", "-n", "--class", "--classdata"},
		"taskset":      nil,
		"chroot":       {"--userspec", "--groups"},
		"unshare":      {"-S", "-G", "-R", "-w", "--setuid", "--setgid", "--root", "--wd", "--map-user", "--map-group", "--map-users", "--map-groups", "--propagation"},
		"nsenter":      {"-t", "-S", "-G", "--target", "--setuid", "--setgid"},
		"flock":        {"-w", "-E", "--wait", "--timeout", "--conflict-exit-code"},
		"runuser":      {"-u", "-g", "-G", "-w", "-s", "--user", "--group", "--supp-group", "--whitelist-environment", "--shell"},
		"sshpass":      {"-p", "-f", "-d", "-P"},
		"screen":       {"-c", "-e", "-h", "-p", "-S", "-T", "-t", "-s", "-X"},
		"rlwrap": {
			"-b", "-C", "-D", "-e", "-f", "-g", "-H", "-l", "-M", "-O", "-P", "-q", "-s", "-S", "-t", "-w", "-z",
			"--break-chars", "--command-name", "--history-no-dupes", "--extra-char-after-completion", "--file",
			"--forget-matching", "--history-filename", "--logfile", "--multi-line-ext", "--only-cook", "--pre-given",
			"--quote-characters", "--histsize", "--substitute-prompt", "--set-term-name", "--wait-before-prompt", "--filter",
		},
		"chrt":    {"-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"},
		"prlimit": {"-p", "-o", "--pid", "--output"},
		"setpriv": {
			"--ambient-caps", "--inh-caps", "--bounding-set", "--ruid", "--euid", "--rgid", "--egid", "--reuid", "--regid",
			"--groups", "--securebits", "--pdeathsig", "--ptracer", "--selinux-label", "--apparmor-profile",
			"--landlock-access", "--landlock-rule", "--seccomp-filter",
		},
		"torsocks": {"-u", "-p", "-a", "-P", "--user", "--pass", "--address", "--port"},
		"systemd-run": {
			"-H", "-M", "-u", "-p", "-E", "--host", "--machine", "--unit", "--property", "--description", "--slice",
			"--expand-environment", "--service-type", "--uid", "--gid", "--nice", "--working-directory", "--setenv",
			"--json", "--background", "--path-property", "--socket-property", "--timer-property", "--on-active",
			"--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive", "--on-calendar",
		},
		"unbuffer": nil,
		"strace": {
			"-a", "-b", "-e", "-E", "-I", "-o", "-O", "-p", "-P", "-s", "-S", "-u", "-U", "-X",
			"--abbrev", "--argv0", "--attach", "--columns", "--const-print-style", "--decode-pids", "--detach-on",
			"--env", "--fault", "--inject", "--interruptible", "--kvm", "--output", "--raw", "--read",
			"--signal", "--stack-trace-frame-limit", "--status", "--string-limit", "--summary-columns",
			"--summary-sort-by", "--summary-syscall-overhead", "--syscall-limit", "--trace", "--trace-fds",
			"--trace-path", "--user", "--verbose", "--write",
		},
		"spawn": {"-ignore"},
		"if":    nil,
		"elif":  nil,
		"then":  nil,
		"else":  nil,
		"while": nil,
		"until": nil,
		"do":    nil,
		"{":     nil,
		"!":     nil,
	}
	wrapperLongs = map[string][]string{
		"sudo":    {"--askpass", "--bell", "--background", "--edit", "--help", "--login", "--list", "--non-interactive", "--preserve-env", "--preserve-groups", "--remove-timestamp", "--reset-timestamp", "--set-home", "--shell", "--stdin", "--validate", "--version"},
		"runuser": {"--login", "--preserve-environment", "--pty", "--fast", "--command", "--session-command", "--help", "--version"},
		"env":     {"--ignore-environment", "--null", "--block-signal", "--default-signal", "--ignore-signal", "--list-signal-handling", "--debug", "--help", "--version"},
		"time":    {"--append", "--portability", "--verbose", "--quiet", "--help", "--version"},
		"nice":    {"--help", "--version"},
		"nohup":   {"--help", "--version"},
		"timeout": {"--foreground", "--preserve-status", "--verbose", "--help", "--version"},
		"stdbuf":  {"--help", "--version"},
		"setsid":  {"--ctty", "--fork", "--wait", "--help", "--version"},
		"xargs":   {"--null", "--eof", "--replace", "--max-lines", "--interactive", "--no-run-if-empty", "--exit", "--open-tty", "--show-limits", "--verbose", "--help", "--version"},
		"ionice":  {"--pid", "--pgid", "--uid", "--ignore", "--help", "--version"},
		"taskset": {"--all-tasks", "--pid", "--cpu-list", "--help", "--version"},
		"flock":   {"--shared", "--exclusive", "--unlock", "--nonblock", "--nb", "--close", "--no-fork", "--verbose", "--fcntl", "--help", "--version"},
		"chrt":    {"--all-tasks", "--batch", "--deadline", "--fifo", "--idle", "--other", "--rr", "--ext", "--reset-on-fork", "--pid", "--max", "--verbose", "--help", "--version"},
		"strace": {
			"--absolute-timestamps", "--always-show-pid", "--daemonize", "--debug", "--decode-fds", "--failed-only",
			"--follow-forks", "--help", "--instruction-pointer", "--kill-on-exit", "--no-abbrev", "--output-append-mode",
			"--output-separately", "--quiet", "--relative-timestamps", "--seccomp-bpf", "--stack-trace", "--strings-in-hex",
			"--successful-only", "--summary", "--summary-only", "--summary-wall-clock", "--syscall-number",
			"--syscall-times", "--tips", "--version",
		},
		"torsocks":    {"--shell"},
		"systemd-run": {"--shell"},
	}
	wrapperOperands = map[string]int{"timeout": 1, "chroot": 1, "taskset": 1, "flock": 1, "chrt": 1}
	wrapperAttach   = map[string][]string{
		"taskset": {"-p", "--pid"},
		"chrt":    {"-p", "--pid"},
		"ionice":  {"-p", "-P", "-u", "--pid", "--pgid", "--uid"},
	}
	shellWrappers = []string{"chroot", "unshare", "nsenter"}
	// wrapperShells are the options that make a wrapper run a shell in
	// place of a command.
	wrapperShells   = map[string][]string{"sudo": {"--shell", "--login"}, "torsocks": {"--shell"}, "systemd-run": {"-S", "--shell"}}
	commandWrappers = slices.Sorted(maps.Keys(wrapperValues))
)

// simpleCommand is the program a segment runs, as written, and its
// arguments, past variable assignments, redirections, the function and
// coproc keywords and their names, and wrappers such as sudo, env and
// timeout. A command that runs a shell reading its standard input, such as
// su or script without a command, sudo -s or chroot without one, reads as
// sh. Past maxWrapped wrappers, the program is tooWrapped.
func simpleCommand(words []string) (string, []string) {
	ws := words
	if slices.ContainsFunc(words, func(w string) bool { return strings.ContainsAny(w, "<>") }) {
		ws = nil
		for i := 0; i < len(words); i++ {
			w := words[i]
			if m := redirectWord.FindString(w); m != "" && !strings.ContainsAny(w, " \t\n") {
				if m == w {
					i++
				}
				continue
			}
			ws = append(ws, w)
		}
	}
	for wrappers := 0; len(ws) > 0; wrappers++ {
		if wrappers > maxWrapped {
			return tooWrapped, nil
		}
		for len(ws) > 0 && assignWord.MatchString(ws[0]) {
			ws = ws[1:]
		}
		if len(ws) == 0 {
			return "", nil
		}
		switch {
		case ws[0] == "function":
			ws = ws[min(2, len(ws)):]
			continue
		case ws[0] == "coproc" && len(ws) > 2 && slices.Contains(compoundWords, ws[2]):
			ws = ws[2:]
			continue
		case ws[0] == "coproc":
			ws = ws[1:]
			continue
		}
		prog := ws[0]
		names := commandNames(prog)
		if len(names) == 1 {
			var read func([]string) (string, bool)
			switch n := names[0]; {
			case n == "su", n == "runuser" && !runuserUser(ws[1:]):
				read = suCommand
			case n == "script":
				read = scriptCommand
			}
			if read != nil {
				if _, ok := read(ws[1:]); ok {
					return prog, ws[1:]
				}
				return "sh", nil
			}
		}
		if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool {
			_, ok := wrapperValues[n]
			return !ok
		}) {
			return prog, ws[1:]
		}
		name := names[0]
		if name == "screen" && slices.Contains(ws, "-X") {
			return prog, ws[1:]
		}
		if _, ok := flockCommand(ws[1:]); name == "flock" && ok {
			return prog, ws[1:]
		}
		var attach, shell bool
		if ws, attach, shell = wrapperArgs(name, ws[1:]); attach {
			return "", nil
		}
		if len(ws) == 0 && (shell || slices.Contains(shellWrappers, name)) {
			return "sh", nil
		}
	}
	return "", nil
}

// compoundWords start a compound command, which a coproc given a name runs.
var compoundWords = []string{"{", "if", "while", "until", "for", "select", "case", "[["}

// wrapperArgs is args, those of wrapper name, past its options and
// operands. attach is set when an option makes it act on running
// processes, so that it runs no command, and shell when one makes it run a
// shell in place of a command, as sudo -s does.
func wrapperArgs(name string, args []string) (rest []string, attach, shell bool) {
	values, longs, pids := wrapperValues[name], wrapperLongs[name], wrapperAttach[name]
	ws := args
opts:
	for len(ws) > 0 {
		a := ws[0]
		flag, val, hasVal := a, "", false
		switch {
		case a == "--":
			ws = ws[1:]
			break opts
		case strings.HasPrefix(a, "--"):
			flag, val, hasVal = strings.Cut(longOption(a, values, longs, pids), "=")
		case len(a) > 1 && a[0] == '-':
			if f, _, _ := shortFlag(a, pids, values); slices.Contains(pids, f) {
				attach = true
			}
			flag, val, hasVal = shortFlag(a, values)
			if name == "sudo" || name == "doas" {
				for j := 1; j < len(a) && !slices.Contains(values, "-"+a[j:j+1]); j++ {
					shell = shell || a[j] == 's' || a[j] == 'i'
				}
			}
		}
		attach = attach || slices.Contains(pids, flag)
		shell = shell || slices.Contains(wrapperShells[name], flag)
		switch {
		case name == "env" && (flag == "-S" || flag == "--split-string"):
			if !hasVal {
				if len(ws) < 2 {
					ws = nil
					break opts
				}
				ws = ws[1:]
				val = ws[0]
			}
			ws = append(splitWords(val), ws[1:]...)
		case slices.Contains(values, flag):
			if hasVal {
				ws = ws[1:]
			} else {
				ws = ws[min(2, len(ws)):]
			}
		case strings.HasPrefix(a, "-") || assignWord.MatchString(a):
			ws = ws[1:]
		default:
			break opts
		}
	}
	return ws[min(wrapperOperands[name], len(ws)):], attach, shell
}

// longOption is a, a long option, with its name in full when it is a unique
// prefix of one of known, as getopt_long reads an abbreviation.
func longOption(a string, known ...[]string) string {
	name, val, hasVal := strings.Cut(a, "=")
	match, ambiguous := "", false
	for _, k := range known {
		for _, o := range k {
			switch {
			case o == name:
				return a
			case len(name) > 2 && strings.HasPrefix(o, "--") && strings.HasPrefix(o, name) && o != match:
				ambiguous = ambiguous || match != ""
				match = o
			}
		}
	}
	switch {
	case match == "" || ambiguous:
		return a
	case hasVal:
		return match + "=" + val
	}
	return match
}

// flockCommand is the command line flock runs through sh -c when given -c
// or --command after its lock file, which it reads only in that place.
func flockCommand(args []string) (string, bool) {
	ws, _, _ := wrapperArgs("flock", args)
	if len(ws) > 1 && (ws[0] == "-c" || ws[0] == "--command") {
		return ws[1], true
	}
	return "", false
}

// runuserUser reports whether runuser's args give -u or --user, which makes
// it run the command after its options instead of reading -c as su does.
func runuserUser(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return false
		case strings.HasPrefix(a, "--"):
			long, _, hasVal := strings.Cut(longOption(a, suValues, suLongs, []string{"--user"}), "=")
			if long == "--user" {
				return true
			}
			if slices.Contains(suValues, long) && !hasVal {
				i++
			}
		case slices.Contains(suValues, a):
			i++
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				if a[j] == 'u' {
					return true
				}
				if slices.Contains(suValues, "-"+a[j:j+1]) {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
		}
	}
	return false
}

// splitWords is the words of the command line s, as env -S and xargs split
// them.
func splitWords(s string) []string {
	var out []string
	for _, ws := range shellSegments(s) {
		out = append(out, ws...)
	}
	return out
}

// command is a program a segment runs, as simpleCommand reads it.
type command struct {
	prog string
	args []string
}

// maxWrapped bounds how many commands one segment's words are read as, and
// how many wrappers simpleCommand reads past.
const maxWrapped = 16

// tooWrapped is the program simpleCommand gives past maxWrapped wrappers. It
// holds $ so that, like a parameter, it reads as any program.
const tooWrapped = "$wrapped"

// commands lists the commands a segment's words run: the one simpleCommand
// finds, the command a glob pattern program also naming a wrapper would
// wrap, the commands find runs with -exec, -execdir, -ok or -okdir, and the
// command GNU parallel runs, which may be one word that it splits. limited
// is set past maxWrapped.
func commands(words []string) (out []command, limited bool) {
	queue := [][]string{words}
	for len(queue) > 0 {
		ws := queue[0]
		queue = queue[1:]
		for len(ws) > 0 {
			prog, args := simpleCommand(ws)
			if prog == "" {
				break
			}
			if len(out) == maxWrapped || prog == tooWrapped {
				return out, true
			}
			out = append(out, command{prog, args})
			if hasName(prog, "find") {
				for k := 0; k < len(args); k++ {
					if !slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir"}, args[k]) {
						continue
					}
					end := k + 1
					for end < len(args) && args[end] != ";" && args[end] != "+" {
						end++
					}
					queue = append(queue, args[k+1:end])
					k = end
				}
			}
			if hasName(prog, "parallel") {
				if _, cmd, _, _ := parallelArgs(args); len(cmd) > 0 {
					if strings.ContainsAny(cmd[0], " \t") {
						cmd = append(splitWords(cmd[0]), cmd[1:]...)
					}
					queue = append(queue, cmd)
				}
			}
			ws = wrapped(prog, args)
		}
	}
	return out, false
}

// xargsFiles reports whether xargs or parallel runs prog, as words have it,
// adding the words it reads to its arguments, and the files it reads them
// from with -a, or parallel's ::::, instead of standard input. parallel
// given its inputs after ::: reads none.
func xargsFiles(words []string, prog string) (bool, []string) {
	before := words
	if k := slices.Index(words, prog); k >= 0 {
		before = words[:k]
	}
	x := slices.IndexFunc(before, func(w string) bool { return hasName(w, "xargs", "parallel") })
	if x < 0 {
		return false, nil
	}
	name := commandNames(words[x])[0]
	k := slices.Index(words[x+1:], prog) + x + 1
	if k == x {
		if name == "xargs" || prog == "sh" {
			return false, nil
		}
		k = len(words)
	}
	var files []string
	if name == "parallel" {
		for j, w := range words[x+1:] {
			switch w {
			case ":::", ":::+":
				return false, nil
			case "::::", "::::+":
				return true, slices.DeleteFunc(slices.Clone(words[x+2+j:]), func(f string) bool { return strings.HasPrefix(f, ":::") })
			}
		}
	}
	for j := x + 1; j < k; j++ {
		a := words[j]
		values := wrapperValues["xargs"]
		if name == "parallel" {
			values = parallelValues
		}
		flag, val, hasVal := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "--") {
			flag, val, hasVal = shortFlag(a, values)
		}
		if flag != "-a" && flag != "--arg-file" {
			continue
		}
		if !hasVal && j+1 < k {
			j++
			val = words[j]
		}
		files = append(files, val)
	}
	return true, files
}

// shells take a command line as the argument to -c.
var shells = []string{"bash", "sh", "dash", "zsh", "ash", "ksh", "rbash", "mksh", "yash", "posh", "fish", "tcsh", "csh"}

// unknownProgram reports whether prog is a parameter expansion or a
// substitution, which may run any program, a shell included.
func unknownProgram(prog string) bool {
	return strings.Contains(prog, "$")
}

// codeInterpreter reports whether prog is an interpreter of a language other
// than the shell's, such as python3 or node.
func codeInterpreter(prog string) bool {
	return slices.ContainsFunc(commandNames(prog), func(n string) bool {
		return pythonName.MatchString(n) || slices.Contains([]string{"perl", "ruby", "node", "nodejs", "php", "expect"}, n)
	})
}

// inlineCommand is the command line prog, run with args, takes as an
// argument and runs: a shell's -c string, the words eval joins, the -c
// string su, runuser, flock or script runs, the command watch runs, the
// commands find runs with -exec and the like, the command line GNU parallel
// runs, those of socat's EXEC and SYSTEM addresses, the commands tmux or
// screen runs or types, or the commands expect's -c script runs with spawn
// or exec, without the rest of its Tcl. A program that is a parameter or a
// substitution is read as a shell. A glob pattern program gives the lines
// of every program it names, joined.
func inlineCommand(prog string, args []string) (string, bool) {
	var lines []string
	for _, r := range []struct {
		names []string
		read  func([]string) (string, bool)
	}{
		{[]string{"eval"}, func(a []string) (string, bool) { return strings.Join(a, " "), len(a) > 0 }},
		{[]string{"su", "runuser"}, suCommand},
		{[]string{"watch"}, watchCommand},
		{[]string{"flock"}, flockCommand},
		{[]string{"script"}, scriptCommand},
		{[]string{"find"}, findCommand},
		{[]string{"parallel"}, parallelCommand},
		{[]string{"socat"}, socatCommand},
		{[]string{"tmux"}, tmuxCommand},
		{[]string{"screen"}, screenCommand},
		{[]string{"expect"}, expectCommand},
		{[]string{"sg"}, sgCommand},
		{[]string{"trap"}, trapCommand},
		{shells, shellCommandLine},
	} {
		if hasName(prog, r.names...) {
			if l, ok := r.read(args); ok {
				lines = append(lines, l)
			}
		}
	}
	if unknownProgram(prog) {
		if l, ok := shellCommandLine(args); ok {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, " ; "), len(lines) > 0
}

// dashC reports whether a shell's args give -c before its first operand,
// whether or not a command line follows.
func dashC(args []string) bool {
	for _, a := range args {
		if a == "--" || len(a) < 2 || a[0] != '-' && a[0] != '+' {
			return false
		}
		if a[0] == '-' && a[1] != '-' && strings.IndexByte(a, 'c') > 0 {
			return true
		}
	}
	return false
}

// shellCommandLine is the -c string a shell run with args takes.
func shellCommandLine(args []string) (string, bool) {
	inline := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--", a == "-":
			if inline && i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case a == "--rcfile", a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			inline = inline || a[0] == '-' && strings.IndexByte(a, 'c') > 0
			// As in bash, each o or O in a bundle takes the next argument.
			i += strings.Count(a, "o") + strings.Count(a, "O")
		case inline:
			return a, true
		default:
			return "", false
		}
	}
	return "", false
}

// sgCommand is the command line sg runs through sh -c: the word after its
// group, with or without -c before it.
func sgCommand(args []string) (string, bool) {
	if len(args) > 0 && args[0] == "-" {
		args = args[1:]
	}
	if len(args) > 1 && args[1] == "-c" {
		args = slices.Delete(slices.Clone(args), 1, 2)
	}
	if len(args) < 2 {
		return "", false
	}
	return args[1], true
}

// trapCommand is the command line trap runs on a signal, its first operand
// past -- when it sets one.
func trapCommand(args []string) (string, bool) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) < 2 || strings.HasPrefix(args[0], "-") {
		return "", false
	}
	return args[0], true
}

// expectCommand is the command lines expect's -c script runs with spawn or
// exec, or the whole script when it uses a Tcl command that runs code or
// opens connections otherwise.
func expectCommand(args []string) (string, bool) {
	script := expectScript(args)
	if tclIndirect.MatchString(script) {
		return script, true
	}
	var lines []string
	for _, m := range spawnLine.FindAllStringSubmatch(script, -1) {
		lines = append(lines, m[1])
	}
	return strings.Join(lines, "\n"), slices.Contains(args, "-c")
}

var (
	suValues       = []string{"-c", "-s", "-g", "-G", "-w", "--command", "--session-command", "--shell", "--group", "--supp-group", "--whitelist-environment"}
	suLongs        = []string{"--login", "--preserve-environment", "--pty", "--fast", "--help", "--version"}
	scriptValues   = []string{"-c", "-B", "-E", "-I", "-O", "-o", "-T", "-m", "--command", "--log-io", "--echo", "--log-in", "--log-out", "--output-limit", "--log-timing", "--logging-format"}
	scriptLongs    = []string{"--append", "--return", "--flush", "--force", "--quiet", "--timing", "--help", "--version"}
	watchValues    = []string{"-n", "-q", "--interval", "--equexit"}
	watchLongs     = []string{"--beep", "--color", "--no-color", "--differences", "--errexit", "--chgexit", "--exec", "--precise", "--no-title", "--no-wrap", "--no-linewrap", "--help", "--version"}
	parallelValues = []string{"-a", "-d", "-E", "-I", "-j", "-P", "-n", "-N", "-L", "-l", "-s", "-S", "-C", "--arg-file", "--delimiter", "--jobs", "--max-procs", "--max-args", "--max-lines", "--max-chars", "--sshlogin", "--sshloginfile", "--slf", "--colsep", "--joblog", "--results", "--res", "--tmpdir", "--timeout", "--delay", "--retries", "--env", "--workdir", "--wd", "--basefile", "--bf", "--transferfile", "--tf", "--return", "--tagstring", "--memfree", "--load", "--nice", "--halt", "--block", "--recstart", "--recend", "--shebang-wrap", "-J", "--profile", "--header", "--ssh", "--limit", "--rpl", "--termseq", "--filter", "--sshdelay", "--group-by", "--trim", "--arg-sep", "--arg-file-sep", "--ctagstring", "--block-size", "--sshlogin-file", "--max-replace-args", "--transfer-file", "--sqlmaster", "--sqlworker"}
)

// suCommand is the -c or --command string su, or runuser without -u, runs
// through the target user's shell: the last one given, as su keeps.
func suCommand(args []string) (string, bool) {
	return optionCommand(args, suValues, suLongs, "-c", "--command", "--session-command")
}

// scriptCommand is the command line script runs with -c or --command.
func scriptCommand(args []string) (string, bool) {
	return optionCommand(args, scriptValues, scriptLongs, "-c", "--command")
}

// optionCommand is the value of the last of the options names in args,
// whose options that take a value are values and those that do not longs.
func optionCommand(args, values, longs []string, names ...string) (string, bool) {
	line, found := "", false
	for i := 0; i < len(args); i++ {
		a := args[i]
		var flag, val string
		var attached bool
		if strings.HasPrefix(a, "--") {
			flag, val, attached = strings.Cut(longOption(a, values, longs), "=")
		} else {
			flag, val, attached = shortFlag(a, values)
		}
		if !slices.Contains(values, flag) {
			continue
		}
		if !attached {
			if i++; i == len(args) {
				break
			}
			val = args[i]
		}
		if slices.Contains(names, flag) {
			line, found = val, true
		}
	}
	return line, found
}

// socatCommand is the command lines socat's EXEC: and SYSTEM: addresses
// run, each read both as socat 1.7.4 and later pass it on, without its
// quotes and escapes, and as written, as older versions pass it.
func socatCommand(args []string) (string, bool) {
	var lines []string
	for _, a := range args {
		for _, part := range socatParts(a) {
			typ, rest, ok := strings.Cut(part, ":")
			if t := strings.ToUpper(strings.TrimSpace(typ)); ok && (t == "EXEC" || t == "SYSTEM") {
				raw, plain := socatParams(rest)
				lines = append(lines, plain, raw)
			}
		}
	}
	return strings.Join(lines, " ; "), len(lines) > 0
}

// watchCommand is the command line watch runs through sh -c, its words
// joined by spaces, or with -x, which runs them directly, quoted.
func watchCommand(args []string) (string, bool) {
	direct := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--") {
			a = longOption(a, watchValues, watchLongs)
		}
		switch {
		case a == "--":
			return joinCommand(args[i+1:], direct)
		case a == "--exec":
			direct = true
		case slices.Contains(watchValues, a):
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				if a[j] == 'x' {
					direct = true
				}
				if slices.Contains(watchValues, "-"+a[j:j+1]) {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
		default:
			return joinCommand(args[i:], direct)
		}
	}
	return "", false
}

// findCommand is the commands find's -exec, -execdir, -ok and -okdir
// actions run, each quoted and separated by semicolons.
func findCommand(args []string) (string, bool) {
	var lines []string
	for i := 0; i < len(args); i++ {
		if !slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir"}, args[i]) {
			continue
		}
		j := i + 1
		for j < len(args) && args[j] != ";" && (args[j] != "+" || args[j-1] != "{}") {
			j++
		}
		if line, ok := joinCommand(args[i+1:j], true); ok {
			lines = append(lines, line)
		}
		i = j
	}
	return strings.Join(lines, " ; "), len(lines) > 0
}

// parallelCommand is the command line GNU parallel runs through the shell
// with the arguments after its ::: separators appended, or those arguments
// as commands when it is given none.
func parallelCommand(args []string) (string, bool) {
	_, cmd, inputs, _ := parallelArgs(args)
	if len(cmd) == 0 {
		return strings.Join(inputs, " ; "), len(inputs) > 0
	}
	return joinCommand(append(cmd, inputs...), false)
}

// parallelArgs splits GNU parallel's args into the options it gives that
// take a value, each with that value, the command it runs and the
// arguments after its ::: separators. stdin is set when it runs the lines
// of its standard input as commands, as it does given no command, no :::
// and no -a or --arg-file.
func parallelArgs(args []string) (opts [][2]string, cmd, inputs []string, stdin bool) {
	sep, argFile := ":::", false
	i := 0
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		var flag, val string
		var attached bool
		if strings.HasPrefix(a, "--") {
			flag, val, attached = strings.Cut(a, "=")
		} else {
			flag, val, attached = shortFlag(a, parallelValues)
		}
		if !slices.Contains(parallelValues, flag) {
			continue
		}
		if !attached {
			if i+1 == len(args) {
				break
			}
			i++
			val = args[i]
		}
		opts = append(opts, [2]string{flag, val})
		switch flag {
		case "--arg-sep":
			sep = val
		case "-a", "--arg-file":
			argFile = true
		}
	}
	for _, a := range args[min(i, len(args)):] {
		switch {
		case strings.HasPrefix(a, sep) || strings.HasPrefix(a, ":::"):
			inputs = append(inputs, "")
		case inputs == nil:
			cmd = append(cmd, a)
		default:
			inputs = append(inputs, a)
		}
	}
	stdin = len(cmd) == 0 && inputs == nil && !argFile
	inputs = slices.DeleteFunc(inputs, func(a string) bool { return a == "" })
	return opts, cmd, inputs, stdin
}

// joinCommand is words as one command line: quoted when a program runs them
// as its arguments, or joined by spaces when it hands them to a shell.
func joinCommand(words []string, quote bool) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	if !quote {
		return strings.Join(words, " "), true
	}
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = shellQuote(w)
	}
	return strings.Join(q, " "), true
}

// expectScript is the script expect's -c option gives in args, or empty.
func expectScript(args []string) string {
	for i, a := range args {
		if a == "-c" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// tclIndirect matches the Tcl commands that run code or open connections in
// ways spawnLine does not see, so an expect -c script that uses one is read
// whole, as a shell command line, and blocked.
var tclIndirect = regexp.MustCompile(`\b(?:eval|uplevel|interp|source|socket)\b|\bopen\s+["{]?\||\bpackage\s+require\b`)

// tmuxValues are the options of tmux's commands that run or type a command
// which take a value.
var tmuxValues = map[string]string{
	"new-session": "cefFnstxy", "new": "cefFnstxy",
	"new-window": "ceFnt", "neww": "ceFnt",
	"split-window": "ceFlt", "splitw": "ceFlt",
	"respawn-pane": "cet", "respawnp": "cet", "respawn-window": "cet", "respawnw": "cet",
	"run-shell": "cdt", "run": "cdt",
	"send-keys": "cNt", "send": "cNt",
	"display-popup": "bcdehsStTwxy", "popup": "bcdehsStTwxy",
	"if-shell": "t", "if": "t",
	"pipe-pane": "t", "pipep": "t",
	"set-buffer": "bnt", "setb": "bnt",
}

// tmuxUnread are the tmux commands that run or type text the gate does not
// read: from a file, a prompt, hex keys or the default-command option.
var tmuxUnread = []string{"load-buffer", "loadb", "source-file", "source", "command-prompt", "default-command", "default-shell"}

// tmuxCommand is the command lines tmux runs, given args: that of its -c
// option, and those of each of its commands, separated by ;, that runs or
// types one, such as new-session or send-keys.
func tmuxCommand(args []string) (string, bool) {
	var lines []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			values := []string{"-c", "-f", "-L", "-S", "-T"}
			flag, val, hasVal := shortFlag(a, values)
			if !slices.Contains(values, flag) {
				continue
			}
			if !hasVal && i+1 < len(args) {
				i++
				val = args[i]
			}
			if flag == "-c" {
				lines = append(lines, val)
			}
			continue
		}
		end := slices.Index(args[i:], ";")
		if end < 0 {
			end = len(args)
		} else {
			end += i
		}
		if values, ok := tmuxValues[a]; ok {
			cmd := args[i+1 : end]
			for len(cmd) > 0 && len(cmd[0]) > 1 && cmd[0][0] == '-' {
				flag := cmd[0]
				cmd = cmd[1:]
				if strings.IndexByte(values, flag[len(flag)-1]) >= 0 && len(cmd) > 0 {
					cmd = cmd[1:]
				}
			}
			if len(cmd) > 0 {
				lines = append(lines, argvLine(cmd))
			}
		}
		i = end
	}
	return strings.Join(lines, "\n"), len(lines) > 0
}

// screenCommand is the command line screen types, given args: the text
// its -X stuff types.
func screenCommand(args []string) (string, bool) {
	for i, a := range args {
		if a == "-X" && i+2 < len(args) && args[i+1] == "stuff" {
			t, _ := unescape(args[i+2])
			return t, true
		}
	}
	return "", false
}

// argvLine is a command line that runs argv as it is: a single word as the
// line it is, as tmux runs one through the shell, else each word quoted.
func argvLine(argv []string) string {
	if len(argv) == 1 {
		return argv[0]
	}
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = shellQuote(a)
	}
	return strings.Join(q, " ")
}

// devStdin are the paths through which a shell given one as its script
// reads standard input.
var devStdin = []string{"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}

// readsStdin reports whether the command words run reads a script on
// standard input: a shell, or a program that is a parameter or a
// substitution, given no script file, -s or /dev/stdin, an interpreter such
// as python3 given no script or code, GNU parallel given no command, which
// runs each line, source /dev/stdin, or a shell's -c
// string or eval's words that run one without redirecting its input. A
// command xargs runs reads none, since xargs gives it no input.
func readsStdin(gc *gateCache, words []string, depth int) bool {
	prog, args := simpleCommand(words)
	if prog == "" {
		return false
	}
	if x, _ := xargsFiles(words, prog); x {
		return false
	}
	if hasName(prog, "parallel") {
		if _, _, _, stdin := parallelArgs(args); stdin {
			return true
		}
	}
	if line, ok := inlineCommand(prog, args); ok {
		if depth == maxHostScanNesting {
			return false
		}
		key := parseKey{line, depth != 0}
		if gc != nil && depth == 0 {
			if r, ok := gc.stdin[key]; ok {
				return r
			}
		}
		r := false
		segs, _ := gc.parse(line, false)
		for _, seg := range segs {
			if seg.feed == -1 && len(stdinRedirects(seg.words)) == 0 && readsStdin(gc, seg.words, depth+1) {
				r = true
				break
			}
		}
		if gc != nil && depth == 0 {
			gc.stdin[key] = r
		}
		return r
	}
	if hasName(prog, "source", ".") {
		return len(args) == 0 || slices.Contains(devStdin, args[0])
	}
	if codeInterpreter(prog) {
		_, stdin := scriptArgs(prog, args)
		return stdin
	}
	if !hasName(prog, shells...) && !unknownProgram(prog) {
		return false
	}
	stdin := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--", a == "-":
			return stdin || i+1 == len(args) || slices.Contains(devStdin, args[i+1])
		case a == "--rcfile", a == "--init-file":
			i++
		case strings.HasPrefix(a, "--"):
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			stdin = stdin || a[0] == '-' && strings.IndexByte(a, 's') > 0
			i += strings.Count(a, "o") + strings.Count(a, "O")
		default:
			return stdin || slices.Contains(devStdin, a)
		}
	}
	return true
}

// stdinRedirects lists the redirections of standard input in words, each as
// its operator, such as < or <<<, and its target.
func stdinRedirects(words []string) [][2]string {
	var out [][2]string
	for k := 0; k < len(words); k++ {
		if !strings.Contains(words[k], "<") {
			continue
		}
		m := redirectWord.FindString(words[k])
		op := strings.TrimLeft(m, "0123456789")
		if op == "" || op[0] != '<' || len(op) < len(m) && m[:len(m)-len(op)] != "0" {
			continue
		}
		target := words[k][len(m):]
		if m == words[k] && k+1 < len(words) {
			k++
			target = words[k]
		}
		out = append(out, [2]string{op, target})
	}
	return out
}

// pipedStdin reports whether a segment of segs takes standard input from a
// pipe, a group's or a redirection other than a heredoc, which also feeds a
// shell in a group, loop or function it runs, or after it with exec.
func pipedStdin(segs []segment) bool {
	return slices.ContainsFunc(segs, func(s segment) bool {
		return s.feed != -1 || slices.ContainsFunc(stdinRedirects(s.words), func(r [2]string) bool {
			return r[0] != "<<" && r[0] != "<<-" && r[1] != "-"
		})
	})
}

// stdinScripts is what segs[i] reads as a script on standard input, when it
// reads one, as segmentInput finds it; piped is pipedStdin(segs). A
// program that is a parameter or a substitution counts only when a pipe or
// a redirection feeds it, since it may be any program. unread is also set
// when it is a coproc that runs a compound command or reads one, or a shell
// whose script is a substitution, a device or a /proc file, such as
// /dev/fd/3. A coproc of two words may be a name followed by a subshell,
// which the tokenizer splits off.
func stdinScripts(gc *gateCache, segs []segment, i int, piped bool) (lines, files []string, unread bool) {
	if w := segs[i].words; w[0] == "coproc" {
		return nil, nil, len(w) < 3 || slices.Contains(compoundWords, w[1]) || slices.Contains(compoundWords, w[2]) || readsStdin(gc, w, 0)
	}
	if prog, args := simpleCommand(segs[i].words); hasName(prog, "source", ".") || hasName(prog, shells...) {
		files, _ := scriptArgs(prog, args)
		for _, a := range files {
			if strings.Contains(a, substMarker) || !slices.Contains(devStdin, a) && (strings.HasPrefix(a, "/dev/") || strings.HasPrefix(a, "/proc/")) {
				return nil, nil, true
			}
		}
	}
	if !readsStdin(gc, segs[i].words, 0) {
		return nil, nil, false
	}
	if prog, _ := simpleCommand(segs[i].words); unknownProgram(prog) && segs[i].feed == -1 && len(stdinRedirects(segs[i].words)) == 0 {
		return nil, nil, false
	}
	return segmentInput(segs, i, piped)
}

// segmentInput is what segs[i] reads on standard input: text, from echo,
// printf, a here-string or a heredoc, and files, from cat or a <
// redirection, through any number of cats. unread is set when it reads from
// anything else, such as another program, a group, a substitution, a
// parameter or a redirection of another command, which the gate cannot see.
// piped is pipedStdin(segs). Each segment is read once, so the work is
// linear in the segments.
func segmentInput(segs []segment, i int, piped bool) (lines, files []string, unread bool) {
	seen := map[string]bool{}
	visited := map[int]bool{}
	text := func(t string, ok bool) {
		switch {
		case !ok || strings.Contains(t, "$"):
			unread = true
		case !seen[t]:
			seen[t] = true
			lines = append(lines, t)
		}
	}
	var input func(i int)
	output := func(j int) {
		prog, args := simpleCommand(segs[j].words)
		names := commandNames(prog)
		switch {
		case segs[j].subst || len(names) != 1:
			unread = true
		case names[0] == "echo":
			for len(args) > 0 && echoOptions.MatchString(args[0]) {
				args = args[1:]
			}
			t := strings.Join(args, " ")
			text(t, true)
			d, _ := unescape(t)
			text(d, true)
		case names[0] == "printf":
			if len(args) > 0 && args[0] == "--" {
				args = args[1:]
			}
			if len(args) > 0 && !strings.HasPrefix(args[0], "-v") {
				text(printfText(args[0], args[1:]))
			}
		case names[0] == "cat":
			operands := 0
			for _, a := range args {
				switch {
				case a == "-" || slices.Contains(devStdin, a):
					input(j)
				case strings.HasPrefix(a, "-"):
					continue
				case strings.Contains(a, "$"):
					unread = true
				default:
					files = append(files, a)
				}
				operands++
			}
			if operands == 0 {
				input(j)
			}
		default:
			unread = true
		}
	}
	input = func(i int) {
		if visited[i] {
			return
		}
		visited[i] = true
		seg := segs[i]
		if seg.subst {
			unread = true
			return
		}
		rs := stdinRedirects(seg.words)
		heredoc := 0
		for _, r := range rs {
			switch {
			case r[0] == "<<" || r[0] == "<<-":
				if heredoc < len(seg.heredocs) && !seen[seg.heredocs[heredoc]] {
					seen[seg.heredocs[heredoc]] = true
					lines = append(lines, seg.heredocs[heredoc])
				}
				heredoc++
			case r[1] == "" || strings.Contains(r[1], "$"):
				unread = true
			case r[0] == "<<<":
				text(r[1], true)
			case r[0] == "<" || r[0] == "<>":
				files = append(files, r[1])
			case r[0] == "<&" && r[1] != "-":
				unread = true
			}
		}
		switch {
		case len(rs) > 0:
		case seg.feed >= 0:
			output(seg.feed)
		case seg.feed == pipeGroup || piped:
			unread = true
		}
	}
	input(i)
	return lines, files, unread
}

var echoOptions = regexp.MustCompile(`^-[neE]+$`)

// maxPrinted bounds the text printfText writes, and maxPrintedWidth the
// field widths and precisions it honors.
const (
	maxPrinted      = 1 << 20
	maxPrintedWidth = 1024
)

// printfText is what printf writes for format and args, with the arguments
// of %b decoded as echo -e does; ok is false past maxPrinted or
// maxPrintedWidth.
func printfText(format string, args []string) (string, bool) {
	var b strings.Builder
	next := func() string {
		if len(args) == 0 {
			return ""
		}
		a := args[0]
		args = args[1:]
		return a
	}
	for {
		left := len(args)
		for i := 0; i < len(format); i++ {
			c := format[i]
			switch {
			case c == '\\' && i+1 < len(format) && format[i+1] == 'c':
				b.WriteString(`\c`)
				i++
				continue
			case c == '\\' && i+1 < len(format):
				i = escape(format, i, false, &b)
				continue
			case c != '%':
				b.WriteByte(c)
				continue
			case i+1 < len(format) && format[i+1] == '%':
				b.WriteByte('%')
				i++
				continue
			}
			spec, width, prec, j := "%", 0, -1, i+1
			for ; j < len(format) && strings.IndexByte("-+ #0'", format[j]) >= 0; j++ {
				if format[j] != '\'' {
					spec += format[j : j+1]
				}
			}
			for ; j < len(format) && strings.IndexByte("0123456789*.", format[j]) >= 0; j++ {
				n := int(format[j] - '0')
				switch format[j] {
				case '.':
					prec = 0
					spec += "."
					continue
				case '*':
					n, _ = strconv.Atoi(next())
					n = max(n, -n)
				}
				if prec >= 0 {
					prec = prec*10 + n
				} else {
					width = width*10 + n
				}
				if width > maxPrintedWidth || prec > maxPrintedWidth {
					return "", false
				}
				spec += strconv.Itoa(n)
			}
			if j == len(format) {
				b.WriteString(format[i:])
				break
			}
			i = j
			a := next()
			switch conv := format[j]; conv {
			case 'd', 'i', 'u', 'o', 'x', 'X':
				v, err := strconv.ParseInt(a, 0, 64)
				if len(a) > 1 && (a[0] == '\'' || a[0] == '"') {
					v, err = int64(a[1]), nil
				}
				if conv == 'i' || conv == 'u' {
					conv = 'd'
				}
				if err == nil {
					a = fmt.Sprintf(spec+string(conv), v)
				}
			case 'e', 'E', 'f', 'F', 'g', 'G':
				if v, err := strconv.ParseFloat(a, 64); err == nil {
					a = fmt.Sprintf(spec+string(conv), v)
				}
			case 'c':
				a = a[:min(len(a), 1)]
			case 'b':
				var stop bool
				if a, stop = unescape(a); stop {
					if prec >= 0 && prec < len(a) {
						a = a[:prec]
					}
					b.WriteString(a)
					return b.String(), b.Len() <= maxPrinted
				}
				fallthrough
			default:
				if prec >= 0 && prec < len(a) {
					a = a[:prec]
				}
			}
			b.WriteString(a)
			if b.Len() > maxPrinted {
				return "", false
			}
		}
		if len(args) == 0 || len(args) == left {
			return b.String(), true
		}
	}
}

// hostTool describes a network tool whose arguments name hosts: hostFlags
// take a host, valueFlags take something else (a port, a file, a count) that
// must not be read as one, and shellFlags take a command line, such as
// rsync's remote shell, whose hosts are read. Without positional, only flags
// name hosts; with firstOnly, only the first positional argument does, as
// for ssh, where the rest is the remote command. With remotePaths,
// positional arguments are scp and rsync operands, which name a host only
// when remote, as host:path, unless firstOnly, as for sftp, whose bare
// destination is a host. With bundled, short options combine getopt style,
// as in -vp 22 or -p22. With sshOptions, -o takes an ssh_config option and
// -F an ssh_config file, whose hosts are read too. With sshConfig, the tool
// connects over ssh, which reads the default user and system config unless
// -F is given. programFlags take a local program the tool runs in place of
// ssh, which is read like a script. With nmap, positional arguments are
// nmap target specifications, and with socat, socat addresses. rcFlags take
// a key=value setting, such as wget -e and git -c, read by rcOption;
// listFlags a file of targets, or - for standard input, such as nmap -iL;
// and connectFlags route traffic for a host to an address, as curl's
// --connect-to and --resolve do, read by route. listenFlags make the tool
// listen, with its positional address the one it binds, so an unspecified
// one there names no target. With urls, a positional argument or host flag
// value is a URL that may lack its scheme, as curl and wget take, so its
// host is read past any path and even when it is a plain number, and with
// globs its {} sets are expanded as curl does. A tool with longs takes a
// unique prefix of a long option, as getopt_long and optparse do; longs
// holds its long options the other lists leave out. optionalFlags are short
// options whose value, if any, is joined to them, as mysql's -p, so they
// end a bundle and never take the next word. hosts, when set, reads the
// hosts in a positional argument (flag "") or a valueFlags value, such as a
// libpq connection string, in place of reading a positional argument as
// one. denyFlags make the tool read options or targets from a source the
// gate does not check.
type hostTool struct {
	hostFlags     []string
	valueFlags    []string
	shellFlags    []string
	programFlags  []string
	rcFlags       []string
	listFlags     []string
	connectFlags  []string
	listenFlags   []string
	optionalFlags []string
	denyFlags     []string
	longs         []string
	positional    bool
	firstOnly     bool
	remotePaths   bool
	bundled       bool
	sshOptions    bool
	sshConfig     bool
	nmap          bool
	socat         bool
	curl          bool
	git           bool
	ports         bool
	envUser       bool
	urls          bool
	globs         bool
	hosts         func(flag, val string) []string
}

var (
	pingTool  = hostTool{positional: true, bundled: true, valueFlags: []string{"-c", "-i", "-I", "-s", "-t", "-W", "-w", "-l", "-p", "-Q", "-M", "-m"}}
	traceTool = hostTool{positional: true, bundled: true, valueFlags: []string{"-f", "-m", "-p", "-q", "-w", "-s", "-i", "-z", "-N", "-t", "-g", "-c", "-l", "-P", "-o"}}
	mtrTool   = hostTool{positional: true, bundled: true, valueFlags: []string{"-F", "-I", "-a", "-f", "-m", "-U", "-P", "-L", "-s", "-B", "-i", "-G", "-Q", "-Z", "-M", "-c", "-o", "-y"}}
	ncTool    = hostTool{positional: true, bundled: true, ports: true, listenFlags: []string{"-l", "--listen"}, hostFlags: []string{"-x", "--proxy"}, shellFlags: []string{"-e", "-c", "--sh-exec", "--exec"}, valueFlags: []string{"-p", "-s", "-w", "-i", "-q", "-X", "-o", "-O", "-T", "-V", "--lua-exec", "--output", "--append-output", "--hex-dump", "--proxy-type", "--proxy-auth", "--source", "--source-port", "--wait", "--idle-timeout", "--max-conns", "--allow", "--allowfile", "--deny", "--denyfile"}}
	// scp's and sftp's options are OpenSSH 9.9's.
	scpTool  = hostTool{positional: true, remotePaths: true, bundled: true, sshOptions: true, sshConfig: true, hostFlags: []string{"-J"}, shellFlags: []string{"-D"}, programFlags: []string{"-S"}, valueFlags: []string{"-c", "-F", "-i", "-l", "-o", "-P", "-S", "-X"}}
	sftpTool = hostTool{positional: true, firstOnly: true, remotePaths: true, bundled: true, sshOptions: true, sshConfig: true, hostFlags: []string{"-J"}, shellFlags: []string{"-D"}, programFlags: []string{"-S"}, valueFlags: []string{"-B", "-b", "-c", "-F", "-i", "-l", "-o", "-P", "-R", "-S", "-s", "-X"}}
	// rsync's options are rsync 3.x's, with the aliases its manual lists.
	rsyncTool = hostTool{positional: true, remotePaths: true, bundled: true, sshConfig: true, shellFlags: []string{"-e", "--rsh"}, valueFlags: []string{
		"-B", "-f", "-T", "-M", "-@",
		"--info", "--debug", "--stderr", "--backup-dir", "--suffix", "--confine-root", "--chmod", "--checksum-choice", "--cc",
		"--block-size", "--rsync-path", "--max-delete", "--max-size", "--min-size", "--max-alloc", "--partial-dir",
		"--usermap", "--groupmap", "--chown", "--timeout", "--contimeout", "--modify-window", "--temp-dir",
		"--compare-dest", "--copy-dest", "--link-dest", "--compress-choice", "--zc", "--compress-level", "--zl",
		"--compress-threads", "--zt", "--skip-compress", "--filter", "--exclude", "--exclude-from", "--include",
		"--include-from", "--files-from", "--copy-as", "--address", "--port", "--sockopts", "--outbuf",
		"--remote-option", "--out-format", "--log-format", "--log-file", "--log-file-format", "--password-file",
		"--early-input", "--bwlimit", "--stop-after", "--time-limit", "--stop-at", "--write-batch",
		"--only-write-batch", "--read-batch", "--protocol", "--iconv", "--checksum-seed",
	}}
	// pip's long options are pip 25's that share a prefix with --proxy.
	pipHostTool = hostTool{hostFlags: []string{"--proxy"}, longs: []string{"--pre", "--prefer-binary", "--prefix", "--progress-bar"}}
	// curl's and wget's options are curl 8.14's and GNU Wget 1.25's, wget's
	// with the hidden and --no- forms its getopt_long table holds. curl
	// takes no abbreviation.
	curlTool = hostTool{positional: true, bundled: true, curl: true, urls: true, globs: true, denyFlags: []string{"-K", "--config", "--expand-url"}, hostFlags: []string{
		"-x", "--proxy", "--preproxy", "--proxy1.0", "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "--url", "--doh-url", "--ipfs-gateway",
	}, connectFlags: []string{"--connect-to", "--resolve"}, valueFlags: []string{
		"-A", "-b", "-c", "-C", "-d", "-D", "-e", "-E", "-F", "-H", "-h", "-K", "-m", "-o", "-P", "-Q", "-r", "-t", "-T",
		"-u", "-U", "-w", "-X", "-y", "-Y", "-z",
		"--abstract-unix-socket", "--alt-svc", "--aws-sigv4", "--cacert", "--capath", "--cert", "--cert-type",
		"--ciphers", "--config", "--connect-timeout", "--continue-at", "--cookie", "--cookie-jar",
		"--create-file-mode", "--crlfile", "--curves", "--data", "--data-ascii", "--data-binary", "--data-raw",
		"--data-urlencode", "--delegation", "--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr", "--dns-servers",
		"--dump-header", "--ech", "--egd-file", "--engine", "--etag-compare", "--etag-save",
		"--expect100-timeout", "--form", "--form-string", "--ftp-account", "--ftp-alternative-to-user",
		"--ftp-method", "--ftp-port", "--ftp-ssl-ccc-mode", "--happy-eyeballs-timeout-ms", "--haproxy-clientip",
		"--header", "--help", "--hostpubmd5", "--hostpubsha256", "--hsts", "--interface", "--ip-tos",
		"--json", "--keepalive-cnt", "--keepalive-time", "--key", "--key-type", "--krb",
		"--libcurl", "--limit-rate", "--local-port", "--login-options", "--mail-auth", "--mail-from", "--mail-rcpt",
		"--max-filesize", "--max-redirs", "--max-time", "--netrc-file", "--noproxy", "--oauth2-bearer", "--output",
		"--output-dir", "--parallel-max", "--pass", "--pinnedpubkey", "--proto", "--proto-default", "--proto-redir",
		"--proxy-cacert", "--proxy-capath", "--proxy-cert", "--proxy-cert-type", "--proxy-ciphers", "--proxy-crlfile",
		"--proxy-header", "--proxy-key", "--proxy-key-type", "--proxy-pass", "--proxy-pinnedpubkey",
		"--proxy-service-name", "--proxy-tls13-ciphers", "--proxy-tlsauthtype", "--proxy-tlspassword",
		"--proxy-tlsuser", "--proxy-user", "--pubkey", "--quote", "--random-file", "--range", "--rate", "--referer",
		"--request", "--request-target", "--retry", "--retry-delay", "--retry-max-time", "--sasl-authzid",
		"--service-name", "--sigalgs", "--socks5-gssapi-service", "--speed-limit", "--speed-time", "--ssl-sessions",
		"--stderr", "--telnet-option", "--tftp-blksize", "--time-cond", "--tls-max", "--tls13-ciphers",
		"--tlsauthtype", "--tlspassword", "--tlsuser", "--trace", "--trace-ascii", "--trace-config", "--unix-socket",
		"--upload-file", "--upload-flags", "--url-query", "--user", "--user-agent", "--variable", "--vlan-priority",
		"--write-out",
	}}
	wgetTool = hostTool{positional: true, bundled: true, urls: true, denyFlags: []string{"--config"}, hostFlags: []string{"-B", "--base"}, rcFlags: []string{"-e", "--execute"}, listFlags: []string{"-i", "--input-file"}, valueFlags: []string{
		"-a", "-A", "-D", "-I", "-l", "-n", "-o", "-O", "-P", "-Q", "-R", "-t", "-T", "-U", "-w", "-X", "-Y",
		"--accept", "--accept-regex", "--append-output", "--bind-address", "--body-data", "--body-file",
		"--ca-certificate", "--ca-directory", "--certificate", "--certificate-type", "--ciphers", "--compression",
		"--config", "--connect-timeout", "--crl-file", "--cut-dirs", "--default-page", "--directory-prefix",
		"--dns-timeout", "--domains", "--dot-style", "--egd-file", "--exclude-directories", "--exclude-domains",
		"--follow-tags", "--ftp-password", "--ftp-user", "--header", "--hsts-file", "--http-passwd",
		"--http-password", "--http-user", "--ignore-tags", "--include-directories", "--level", "--limit-rate",
		"--load-cookies", "--local-encoding", "--max-redirect", "--method", "--no", "--output-document",
		"--output-file", "--password", "--pinnedpubkey", "--post-data", "--post-file", "--prefer-family",
		"--private-key", "--private-key-type", "--progress", "--proxy-passwd", "--proxy-password", "--proxy-user",
		"--proxy__compat", "--quota", "--random-file", "--read-timeout", "--referer", "--regex-type", "--reject",
		"--reject-regex", "--rejected-log", "--remote-encoding", "--retry-on-http-error", "--save-cookies",
		"--secure-protocol", "--start-pos", "--timeout", "--tries", "--use-askpass", "--user", "--user-agent",
		"--wait", "--waitretry", "--warc-dedup", "--warc-file", "--warc-header", "--warc-max-size",
		"--warc-tempdir",
	}, longs: []string{
		"--adjust-extension", "--ask-password", "--auth-no-challenge", "--background", "--backup-converted", "--backups",
		"--cache", "--check-certificate", "--clobber", "--content-disposition", "--content-on-error", "--continue",
		"--convert-file-only", "--convert-links", "--cookies", "--debug", "--delete-after", "--directories", "--dns-cache",
		"--dont-remove-listing", "--follow-ftp", "--force-directories", "--force-html", "--ftps-clear-data-connection",
		"--ftps-fallback-to-ftp", "--ftps-implicit", "--ftps-resume-ssl", "--glob", "--help", "--host-directories",
		"--hsts", "--html-extension", "--htmlify", "--http-keep-alive", "--https-only", "--if-modified-since",
		"--ignore-case", "--ignore-length", "--inet4-only", "--inet6-only", "--iri", "--keep-badhash",
		"--keep-session-cookies", "--mirror", "--netrc", "--no-adjust-extension", "--no-ask-password",
		"--no-auth-no-challenge", "--no-background", "--no-backup-converted", "--no-backups", "--no-cache",
		"--no-check-certificate", "--no-clobber", "--no-config", "--no-content-disposition", "--no-content-on-error",
		"--no-continue", "--no-convert-file-only", "--no-convert-links", "--no-cookies", "--no-debug", "--no-delete-after",
		"--no-directories", "--no-dns-cache", "--no-follow-ftp", "--no-force-directories", "--no-force-html",
		"--no-ftps-clear-data-connection", "--no-ftps-fallback-to-ftp", "--no-ftps-implicit", "--no-ftps-resume-ssl",
		"--no-glob", "--no-host-directories", "--no-hsts", "--no-html-extension", "--no-htmlify", "--no-http-keep-alive",
		"--no-https-only", "--no-if-modified-since", "--no-ignore-case", "--no-ignore-length", "--no-inet4-only",
		"--no-inet6-only", "--no-iri", "--no-keep-badhash", "--no-keep-session-cookies", "--no-mirror", "--no-netrc",
		"--no-no-clobber", "--no-no-config", "--no-no-parent", "--no-page-requisites", "--no-parent", "--no-passive-ftp",
		"--no-preserve-permissions", "--no-protocol-directories", "--no-proxy", "--no-quiet", "--no-random-wait",
		"--no-recursive", "--no-relative", "--no-remove-listing", "--no-report-speed", "--no-restrict-file-names",
		"--no-retr-symlinks", "--no-retry-connrefused", "--no-retry-on-host-error", "--no-save-headers",
		"--no-server-response", "--no-show-progress", "--no-span-hosts", "--no-spider", "--no-strict-comments",
		"--no-timestamping", "--no-trust-server-names", "--no-unlink", "--no-use-server-timestamps", "--no-verbose",
		"--no-warc-cdx", "--no-warc-compression", "--no-warc-digests", "--no-warc-keep-log", "--no-xattr",
		"--page-requisites", "--parent", "--passive-ftp", "--preserve-permissions", "--protocol-directories", "--proxy",
		"--quiet", "--random-wait", "--recursive", "--relative", "--remove-listing", "--report-speed",
		"--restrict-file-names", "--retr-symlinks", "--retry-connrefused", "--retry-on-host-error", "--save-headers",
		"--server-response", "--show-progress", "--span-hosts", "--spider", "--strict-comments", "--timestamping",
		"--trust-server-names", "--unlink", "--use-server-timestamps", "--verbose", "--version", "--warc-cdx",
		"--warc-compression", "--warc-digests", "--warc-keep-log", "--xattr",
	}}
)

var hostTools = map[string]hostTool{
	"curl":   curlTool,
	"wget":   wgetTool,
	"telnet": {positional: true, bundled: true, ports: true, valueFlags: []string{"-b", "-e", "-l", "-n", "-k", "-X"}},
	"socat":  {positional: true, socat: true, valueFlags: []string{"-L", "-W", "-t", "-T", "-b", "-lf", "-lp"}},
	"git":    {bundled: true, git: true, rcFlags: []string{"-c", "--config"}, denyFlags: []string{"--config-env", "--template"}, valueFlags: []string{"-C", "--git-dir", "--work-tree", "--namespace", "--config-env", "--template"}},
	"ftp":    {positional: true, bundled: true, valueFlags: []string{"-P", "-o", "-r", "-s", "-q", "-T", "-u"}},
	"tftp":   {positional: true, bundled: true, valueFlags: []string{"-m", "-c", "-R"}},
	"nmap": {positional: true, nmap: true, listFlags: []string{"-iL"}, denyFlags: []string{"-iR", "--resume"}, hostFlags: []string{"-sI", "--dns-servers", "--proxies"}, valueFlags: []string{
		"-p", "-T", "-oN", "-oX", "-oG", "-oA", "-oS", "-oM", "-iR", "-e", "-g", "-D", "-S",
		"--source-port", "--script", "--script-args", "--script-args-file", "--exclude", "--excludefile",
		"--top-ports", "--port-ratio", "--min-rate", "--max-rate", "--max-retries", "--host-timeout",
		"--scan-delay", "--max-scan-delay", "--min-hostgroup", "--max-hostgroup", "--min-parallelism",
		"--max-parallelism", "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
		"--data-length", "--data", "--data-string", "--ttl", "--datadir", "--stylesheet", "--resume",
		"--version-intensity", "--spoof-mac", "--mtu",
	}},
	"dig":        {positional: true, hostFlags: []string{"-q"}, valueFlags: []string{"-b", "-c", "-f", "-k", "-p", "-t", "-x", "-y"}},
	"host":       {positional: true, bundled: true, valueFlags: []string{"-c", "-N", "-R", "-t", "-W", "-m"}},
	"nslookup":   {positional: true},
	"nc":         ncTool,
	"ncat":       ncTool,
	"netcat":     ncTool,
	"ssh":        {positional: true, firstOnly: true, bundled: true, envUser: true, sshOptions: true, sshConfig: true, hostFlags: []string{"-J"}, valueFlags: []string{"-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q", "-R", "-S", "-W", "-w"}},
	"scp":        scpTool,
	"sftp":       sftpTool,
	"rsync":      rsyncTool,
	"ping":       pingTool,
	"ping6":      pingTool,
	"traceroute": traceTool,
	"tracepath":  traceTool,
	"mtr":        mtrTool,
	"whois":      {positional: true, bundled: true, hostFlags: []string{"-h"}, valueFlags: []string{"-p", "-s", "-T", "-i", "-g"}},
	"nuclei":     {hostFlags: []string{"-u", "-target", "--target", "-p", "-proxy", "--proxy"}},
	"ffuf":       {hostFlags: []string{"-u", "-x", "-replay-proxy"}},
	"pip":        pipHostTool,
	"pip3":       pipHostTool,
	"sqlmap":     {hostFlags: []string{"--proxy"}},
	"psql":       {positional: true, bundled: true, hosts: pgHosts, hostFlags: []string{"-h", "--host"}, valueFlags: []string{"-c", "-d", "-f", "-v", "-L", "-o", "-F", "-P", "-R", "-T", "-p", "-U", "--command", "--dbname", "--file", "--set", "--variable", "--log-file", "--output", "--field-separator", "--pset", "--record-separator", "--table-attr", "--port", "--username"}},
	"pg_dump": {positional: true, bundled: true, hosts: pgHosts, hostFlags: []string{"-h", "--host"}, valueFlags: []string{
		"-d", "-E", "-f", "-F", "-j", "-n", "-N", "-p", "-S", "-t", "-T", "-U", "-Z", "-e",
		"--dbname", "--encoding", "--file", "--format", "--jobs", "--schema", "--exclude-schema", "--port", "--superuser",
		"--table", "--exclude-table", "--username", "--compress", "--extension", "--exclude-extension", "--role",
		"--lock-wait-timeout", "--exclude-table-data", "--section", "--snapshot", "--filter", "--table-and-children",
		"--exclude-table-and-children", "--exclude-table-data-and-children", "--rows-per-insert", "--extra-float-digits",
	}},
	"pg_dumpall": {positional: true, bundled: true, hosts: pgHosts, hostFlags: []string{"-h", "--host"}, valueFlags: []string{"-f", "-d", "-E", "-l", "-p", "-S", "-U", "--file", "--dbname", "--encoding", "--database", "--port", "--superuser", "--username", "--role", "--lock-wait-timeout", "--exclude-database", "--extra-float-digits", "--rows-per-insert", "--filter"}},
	"pg_restore": {positional: true, bundled: true, hosts: pgHosts, hostFlags: []string{"-h", "--host"}, valueFlags: []string{
		"-d", "-f", "-F", "-I", "-j", "-L", "-n", "-N", "-P", "-p", "-S", "-t", "-T", "-U", "-e",
		"--dbname", "--file", "--format", "--index", "--jobs", "--use-list", "--schema", "--exclude-schema", "--function",
		"--port", "--superuser", "--table", "--trigger", "--username", "--role", "--section", "--filter",
	}},
	"mysql":      mysqlTool,
	"mariadb":    mysqlTool,
	"redis-cli":  redisTool,
	"valkey-cli": redisTool,
	"mongosh":    mongoTool,
	"mongo":      mongoTool,
}

// mysql's -p takes a password only when joined to it, as -psecret, and -P
// is the port.
var mysqlTool = hostTool{bundled: true, hostFlags: []string{"-h", "--host"}, optionalFlags: []string{"-p", "-#"}, valueFlags: []string{
	"-D", "-e", "-P", "-S", "-u",
	"--database", "--execute", "--port", "--socket", "--user", "--defaults-file", "--defaults-extra-file",
	"--defaults-group-suffix", "--login-path", "--init-command", "--default-character-set", "--character-sets-dir",
	"--protocol", "--ssl-ca", "--ssl-capath", "--ssl-cert", "--ssl-cipher", "--ssl-key", "--ssl-crl", "--ssl-crlpath",
	"--ssl-mode", "--tls-version", "--tls-ciphersuites", "--plugin-dir", "--default-auth", "--server-public-key-path",
	"--max-allowed-packet", "--net-buffer-length", "--connect-timeout", "--max-join-size", "--select-limit",
	"--delimiter", "--prompt", "--tee", "--bind-address", "--load-data-local-dir",
}}

// redis-cli does not bundle short options; -p is its port.
var redisTool = hostTool{hostFlags: []string{"-h"}, valueFlags: []string{
	"-p", "-s", "-a", "-u", "-n", "-r", "-i", "-d", "-D", "-t",
	"--user", "--pass", "--sni", "--cacert", "--cacertdir", "--cert", "--key", "--tls-ciphers", "--tls-ciphersuites",
	"--rdb", "--functions-rdb", "--pipe-timeout", "--eval", "--pattern", "--quoted-pattern", "--count", "--memkeys-samples",
}}

var mongoTool = hostTool{positional: true, hosts: mongoHosts, valueFlags: []string{
	"--host", "--port", "-u", "-p", "-f", "--username", "--password", "--authenticationDatabase", "--authenticationMechanism",
	"--eval", "--file", "--tlsCAFile", "--tlsCertificateKeyFile", "--tlsCertificateKeyFilePassword", "--tlsCRLFile",
	"--tlsDisabledProtocols", "--apiVersion", "--awsAccessKeyId", "--awsSecretAccessKey", "--awsSessionToken",
	"--gssapiServiceName", "--sspiHostnameCanonicalization", "--sspiRealmOverride", "--keyVaultNamespace", "--kmsURL",
	"--cryptSharedLibPath", "--oidcRedirectUri", "--oidcFlows", "--browser", "--jsContext",
}}

var conninfoEquals = regexp.MustCompile(`\s*=\s*`)

// pgHosts reads the hosts of a libpq connection string given as the
// database: the host and hostaddr of a conninfo string, such as psql
// 'host=db.corp dbname=x', and of a postgres:// or postgresql:// URL's
// query, and each host of the URL's own host list.
func pgHosts(flag, val string) []string {
	if flag != "" && flag != "-d" && flag != "--dbname" {
		return nil
	}
	var out []string
	if strings.HasPrefix(val, "postgres://") || strings.HasPrefix(val, "postgresql://") {
		u, err := url.Parse(val)
		if err != nil {
			return nil
		}
		out = strings.Split(u.Host, ",")
		for _, k := range []string{"host", "hostaddr"} {
			for _, v := range u.Query()[k] {
				out = append(out, strings.Split(v, ",")...)
			}
		}
		return out
	}
	for _, f := range strings.Fields(conninfoEquals.ReplaceAllString(val, "=")) {
		if k, v, ok := strings.Cut(f, "="); ok && (k == "host" || k == "hostaddr") {
			out = append(out, strings.Split(strings.Trim(v, "'"), ",")...)
		}
	}
	return out
}

// mongoHosts reads the host of an address, such as 127.1/db, and each host
// of --host, which may name a replica set as set/host:port,....
func mongoHosts(flag, val string) []string {
	switch flag {
	case "":
		return []string{val}
	case "--host":
		if i := strings.LastIndexByte(val, '/'); i >= 0 {
			val = val[i+1:]
		}
		return strings.Split(val, ",")
	}
	return nil
}

// socatParams is s, what follows a socat address's type, up to the comma
// that starts its options, which socat finds outside quotes, brackets and
// \ escapes: as written, and with those quotes and escapes removed, as
// socat 1.7.4 and later read it.
func socatParams(s string) (raw, plain string) {
	var b strings.Builder
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ',' && depth == 0:
			return s[:i], b.String()
		default:
			switch c {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth = max(0, depth-1)
			}
			b.WriteByte(c)
		}
	}
	return s, b.String()
}

var (
	hostName   = regexp.MustCompile(`(?i)^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?$`)
	hostLabels = regexp.MustCompile(`(?i)^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?)*$`)
	sshToken   = regexp.MustCompile(`%.`)
)

// sshSystemConfig is the system-wide config ssh reads after the user's.
var sshSystemConfig = "/etc/ssh/ssh_config"

// maxSSHConfigFiles bounds how many ssh config files one command's check
// opens and how many Include patterns it expands, maxSSHIncludeDepth how
// deep Include lines are followed, maxHostScanNesting how deep it reads
// command lines inside command lines, such as a ProxyCommand in rsync -e,
// and maxCanonicalDomains how many distinct CanonicalDomains it takes, the
// most ssh accepts on one line.
const (
	maxSSHConfigFiles   = 8
	maxSSHIncludeDepth  = 4
	maxHostScanNesting  = 8
	maxCanonicalDomains = 32
)

// rshEnv are the variables whose value rsync or git runs as a command line,
// to reach the remote host or as an editor, pager or helper.
var rshEnv = []string{
	"RSYNC_RSH=", "RSYNC_CONNECT_PROG=", "GIT_SSH_COMMAND=", "GIT_PROXY_COMMAND=", "GIT_SSH=", "GIT_EDITOR=", "GIT_EXTERNAL_DIFF=",
	"GIT_PAGER=", "GIT_ASKPASS=", "GIT_SEQUENCE_EDITOR=", "SSH_ASKPASS=", "EDITOR=", "VISUAL=",
}

// configEnv are the variables that make a shell, curl, wget or git run or
// read something the gate does not check.
var configEnv = []string{"BASH_ENV=", "ENV=", "PROMPT_COMMAND=", "CURL_HOME=", "WGETRC=", "GIT_CONFIG_PARAMETERS=", "GIT_CONFIG_COUNT=", "GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM=", "GIT_ALLOW_PROTOCOL="}

// proxyVar reports whether name, in any case, is ALL_PROXY or a
// <scheme>_PROXY variable, such as HTTPS_PROXY or FTP_PROXY, whose value is
// the proxy curl and wget use for that scheme.
func proxyVar(name string) bool {
	scheme, ok := strings.CutSuffix(strings.ToUpper(name), "_PROXY")
	if !ok || scheme == "" || scheme == "NO" || scheme == "USE" {
		return false
	}
	return !strings.ContainsFunc(scheme, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '+' && r != '-' && r != '.'
	})
}

// hostScan finds the bare host names the network tools in commands are
// given, calling add for each, and reads the ssh config files they load with
// read, which reads a file for the gate, at most maxSSHConfigFiles of them.
// A relative path is below ws.Cwd. limited is set when it leaves out config
// or a command line past one of its bounds, many past maxSegments,
// stdinUnread when a shell, an interpreter, xargs running a network tool or
// a list option such as nmap -iL reads input the gate cannot see,
// substUnread when a shell or eval runs a command line built from a
// substitution, and unknownHost when a network tool is given a URL whose
// host holds an expansion; while quiet, as for a script in a language other
// than the shell's, it sets none of the last four. With literal, as for literalText, it reads no files and drops no
// case patterns. system is set while it reads the system config, defaults once it
// has read the default configs, and canonicalize, domains and dests collect
// what canonicalHosts needs. proxies are how the command gave the
// workspace's own proxies as proxies, systemScript reports whether a
// script read is a systemFile, wordFlags are the flags of the segment being
// read, and budget counts the text of a script it reads, false past what
// the gate scans. It stops once ctx is done.
type hostScan struct {
	ctx          context.Context
	cache        *gateCache
	done         map[parseKey]*shellVars
	args         []string
	varHosts     map[string]bool
	varWork      int
	expandedText int
	scope        *varScope
	ws           Workspace
	add          func(string)
	read         func(path string) ([]byte, bool)
	files        int
	includes     int
	nesting      int
	sourcing     int
	top          string
	topNames     map[string]int
	sources      map[string]*shellVars
	fileChecks   map[string]bool
	readCache    map[string][]byte
	text         int
	seen         map[string]bool
	limited      bool
	many         bool
	stdinUnread  bool
	substUnread  bool
	unknownHost  bool
	unreadConfig bool
	quiet        bool
	literal      bool
	system       bool
	defaults     bool
	canonicalize bool
	domains      []string
	dests        []string
	proxies      map[proxyUse]bool
	wordFlags    map[string]uint8
	budget       func(text string) bool
	systemScript func(path string) bool
}

// command calls add for the hosts the network tools in cmd name, those
// xargs gives them, and the hosts of the /dev/tcp and /dev/udp paths bash
// connects to.
func (s *hostScan) command(cmd string) {
	if s.ctx.Err() != nil {
		return
	}
	if s.nesting == maxHostScanNesting {
		s.limited = true
		return
	}
	s.nesting++
	defer func() { s.nesting-- }()
	if s.nesting > 1 {
		if s.text += len(cmd); s.text > maxNestedText {
			s.limited = true
			return
		}
	}
	var parent *varScope
	if s.scope != nil {
		parent = &varScope{vars: s.scope.vars, seg: s.scope.seg, nested: true}
	}
	key := parseKey{cmd, s.literal || s.quiet}
	if seen, ok := s.done[key]; ok && (seen == nil || parent != nil && seen == parent.vars) {
		return
	}
	if s.done == nil {
		s.done = map[parseKey]*shellVars{}
	}
	if parent != nil {
		s.done[key] = parent.vars
	} else {
		s.done[key] = nil
	}
	segs, err := s.cache.parse(cmd, s.literal)
	s.many = s.many || !s.quiet && errors.Is(err, errManySegments)
	piped := pipedStdin(segs)
	vars := s.lineVars(cmd, segs, parent)
	defer func(saved *varScope, flags map[string]uint8) {
		s.scope, s.wordFlags = saved, flags
		if !vars.usedParent {
			s.done[key] = nil
		}
	}(s.scope, s.wordFlags)
	segCmds := make([][]command, len(segs))
	expanded := false
	for i, seg := range segs {
		cmds, limited := commands(seg.words)
		s.limited = s.limited || limited || seg.limited
		segCmds[i] = cmds
		for _, cm := range cmds {
			if slices.ContainsFunc(commandNames(cm.prog), func(n string) bool { _, ok := hostTools[n]; return ok }) && slices.ContainsFunc(cm.args, func(a string) bool { return strings.Contains(a, "$") }) {
				expanded = true
			}
		}
	}
	for i, seg := range segs {
		if s.ctx.Err() != nil {
			return
		}
		s.scope = &varScope{vars: vars, seg: i}
		s.wordFlags = seg.flags
		if envSplitExpands(seg.words) {
			s.substUnread = s.substUnread || !s.quiet
		}
		for k, w := range seg.words {
			if k&255 == 255 && s.ctx.Err() != nil {
				return
			}
			if v, ok := strings.CutPrefix(w, "SSH_CONFIG="); ok {
				s.cmdConfig(v)
			}
			for _, env := range rshEnv {
				if v, ok := strings.CutPrefix(w, env); ok {
					for _, l := range s.carried(w, v) {
						s.command(l)
						s.scriptCommand(l)
					}
				}
			}
			if slices.ContainsFunc(configEnv, func(e string) bool { return strings.HasPrefix(w, e) }) {
				s.unreadConfig = s.unreadConfig || !s.quiet
			}
			// bash expands the prompts, PS4 under -x, running what they
			// substitute.
			if name, v, ok := strings.Cut(w, "="); ok && slices.Contains([]string{"PS0", "PS1", "PS2", "PS3", "PS4"}, name) && strings.ContainsAny(v, "$`") {
				s.substUnread = s.substUnread || !s.quiet
			}
			for _, dev := range []string{"/dev/tcp/", "/dev/udp/"} {
				if _, v, ok := strings.Cut(w, dev); ok {
					h, port, _ := strings.Cut(v, "/")
					if port, _, _ = strings.Cut(port, "/"); !s.ws.ownProxy(h, port) {
						s.hostArg(h, false, func(h string) { hostWord(h, s.add) })
					}
				}
			}
			if !s.literal && strings.Contains(w, "$") && strings.Contains(w, "://") {
				if loc := varURLWord.FindStringSubmatchIndex(w); loc != nil {
					s.url(w[loc[2]:])
				}
			}
			if name, v, ok := strings.Cut(w, "="); ok && proxyVar(name) {
				for _, h := range strings.Split(v, ",") {
					s.host(h, &proxyUse{prefix: name + "="})
				}
			}
			if sourced := k > 0 && (seg.words[k-1] == "source" || seg.words[k-1] == "."); expanded && !sourced {
				if assignWord.MatchString(w) {
					_, w, _ = strings.Cut(w, "=")
				}
				var hosts []string
				hostWord(w, func(h string) { hosts = append(hosts, h) })
				if len(hosts) > 0 && !s.workspaceFile(w) {
					for _, h := range hosts {
						s.add(h)
					}
				}
				if hosts, ok := s.scope.expand(w); ok && strings.Contains(w, "$") {
					if span := addrSpan(hosts); len(span) < len(hosts) {
						s.add(span[0])
					} else {
						for _, h := range hosts {
							hostWord(h, s.add)
						}
					}
				}
			}
		}
		lines, _, unread := stdinScripts(s.cache, segs, i, piped)
		s.stdinUnread = s.stdinUnread || unread && !s.quiet
		if prog, _ := simpleCommand(seg.words); !codeInterpreter(prog) {
			for _, l := range lines {
				s.command(l)
			}
		}
		input := func() []string { return s.xargsWords(segs, i, piped, nil) }
		budget := maxWrapped
		for _, cm := range segCmds[i] {
			s.run(cm, seg.words, input, &budget)
		}
	}
}

// run calls add for the hosts command cm names, a command in words: those
// its command line names, those of its arguments when its program is a
// parameter or a substitution, which may be any program, or follow a
// shell's -c string that uses them, as $0 and on, and those a network tool
// is given, with the words xargs gives it and with input, the words it
// reads on standard input. A program the gate does not know that is given
// the name of one it does as an argument, as docker run is, has the rest
// read as that program's command, at most budget times per segment.
func (s *hostScan) run(cm command, words []string, input func() []string, budget *int) {
	if s.ctx.Err() != nil {
		return
	}
	inner, inline := inlineCommand(cm.prog, cm.args)
	if inline {
		s.substUnread = s.substUnread || strings.Contains(inner, substMarker) && !s.quiet
		k := slices.Index(cm.args, inner)
		shell := k >= 0 && (hasName(cm.prog, shells...) || unknownProgram(cm.prog))
		lines := []string{inner}
		for _, a := range cm.args {
			if s.wordFlag(a)&wordExpands != 0 && (strings.Contains(inner, a) || strings.Contains(a, inner)) {
				lines = s.carried(a, inner)
				break
			}
		}
		if shell {
			s.args = slices.Clip(cm.args[k+1:])
		}
		for _, l := range lines {
			s.command(l)
		}
		s.args = nil
		if shell && !s.literal {
			strict := s.runsUnknown(inner)
			for _, a := range cm.args[k+1:] {
				s.argHost(a, strict)
			}
		}
	}
	if unknownProgram(cm.prog) {
		// A program the command assigns literally runs as that program,
		// unless it runs code or other commands, which the gate reads only
		// for a program it sees by name.
		if progs, ok := s.scope.resolve(cm.prog); ok && len(progs) > 0 && !slices.ContainsFunc(progs, unknownProgram) {
			if slices.ContainsFunc(progs, runsCode) {
				s.substUnread = s.substUnread || !s.quiet
			}
			for _, p := range progs {
				s.run(command{p, cm.args}, words, input, budget)
			}
			return
		}
		// One that may split into words runs whatever they name.
		if s.wordFlag(cm.prog)&wordSplits != 0 || strings.Contains(cm.prog, "$@") || strings.Contains(cm.prog, "$*") {
			s.substUnread = s.substUnread || !s.quiet
		}
		for _, a := range cm.args {
			s.argHost(a, true)
		}
		return
	}
	names := commandNames(cm.prog)
	if s.unreadText(cm) || hasName(cm.prog, "expect") && tclIndirect.MatchString(expectScript(cm.args)) || hasName(cm.prog, shells...) && slices.ContainsFunc(cm.args, func(a string) bool {
		return a == "--rcfile" || a == "--init-file" || strings.HasPrefix(a, "--rcfile=") || strings.HasPrefix(a, "--init-file=")
	}) {
		s.unreadConfig = s.unreadConfig || !s.quiet
	}
	// xargs or parallel hands a shell's -c the words it reads, from
	// standard input or its -a and :::: files alike, which it runs as code.
	x, files := xargsFiles(words, cm.prog)
	if x && (inline || dashC(cm.args)) && hasName(cm.prog, shells...) {
		s.stdinUnread = s.stdinUnread || !s.quiet
	}
	for _, name := range names {
		tool, ok := hostTools[name]
		if !ok {
			continue
		}
		args := cm.args
		if x {
			delim := xargsDelim(words, cm.prog)
			args = append(slices.Clone(args), splitOn(s.xargsWords(nil, 0, false, files), delim)...)
			if len(files) == 0 && !templateHostsFixed(words, cm.prog, args) {
				args = append(args, splitOn(input(), delim)...)
			}
		}
		s.toolArgs(tool, args, input)
	}
	if hasName(cm.prog, "parallel") {
		s.parallelLogins(cm.args)
	}
	if hasName(cm.prog, "git") {
		s.gitArgs(cm.args)
	}
	if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(globNames, n) }) {
		return
	}
	k := slices.IndexFunc(cm.args, func(a string) bool {
		return !strings.ContainsAny(a, "*?[") && slices.ContainsFunc(commandNames(a), func(n string) bool { return n != "echo" && n != "printf" && slices.Contains(globNames, n) })
	})
	if k < 0 {
		return
	}
	if *budget == 0 {
		s.limited = true
		return
	}
	*budget--
	cmds, limited := commands(cm.args[k:])
	s.limited = s.limited || limited
	for _, inner := range cmds {
		s.run(inner, words, input, budget)
	}
}

// unreadText reports whether cm makes tmux or screen run or type text the
// gate does not read: tmux's load-buffer, source-file, command-prompt,
// send-keys -H or default-command, or screen's eval, readbuf, source or
// exec.
func (s *hostScan) unreadText(cm command) bool {
	switch {
	case hasName(cm.prog, "tmux"):
		return slices.ContainsFunc(cm.args, func(a string) bool { return slices.Contains(tmuxUnread, a) }) ||
			slices.ContainsFunc(cm.args, func(a string) bool { return a == "send-keys" || a == "send" }) && slices.ContainsFunc(cm.args, func(a string) bool {
				return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'H')
			})
	case hasName(cm.prog, "screen"):
		k := slices.Index(cm.args, "-X")
		return k >= 0 && k+1 < len(cm.args) && slices.Contains([]string{"eval", "readbuf", "source", "exec", "register", "paste"}, cm.args[k+1])
	}
	return false
}

// xargsDelim is the delimiter xargs's -d or -0 sets in words, which run
// prog, or empty.
func xargsDelim(words []string, prog string) string {
	end := slices.Index(words, prog)
	if end < 0 {
		end = len(words)
	}
	for j := 0; j < end; j++ {
		switch a := words[j]; {
		case a == "-0" || a == "--null":
			return "\x00"
		case (a == "-d" || a == "--delimiter") && j+1 < end:
			d, _ := unescape(words[j+1])
			return d
		case strings.HasPrefix(a, "--delimiter="):
			d, _ := unescape(a[len("--delimiter="):])
			return d
		case strings.HasPrefix(a, "-d") && len(a) > 2:
			d, _ := unescape(a[2:])
			return d
		}
	}
	return ""
}

// splitOn splits each of words on delim too, as xargs -d does.
func splitOn(words []string, delim string) []string {
	if delim == "" {
		return words
	}
	var out []string
	for _, w := range words {
		out = append(out, strings.Split(w, delim)...)
	}
	return out
}

// templateHostsFixed reports whether xargs or parallel, in words, puts what
// it reads only into the paths of the URLs args holds: with -I, or always
// for parallel, it replaces a placeholder, and no argument holds it but in
// a URL past its host.
func templateHostsFixed(words []string, prog string, args []string) bool {
	end := slices.Index(words, prog)
	if end < 0 {
		return false
	}
	repl := ""
	for j := 0; j < end; j++ {
		switch a := words[j]; {
		case hasName(a, "parallel"):
			repl = "{}"
		case a == "-I" && j+1 < end:
			repl = words[j+1]
		case strings.HasPrefix(a, "-I") && len(a) > 2:
			repl = a[2:]
		case a == "-i" || a == "--replace":
			repl = "{}"
		case strings.HasPrefix(a, "--replace="):
			repl = a[len("--replace="):]
		}
	}
	if repl == "" {
		return false
	}
	used := false
	for _, a := range args {
		if !strings.Contains(a, repl) {
			continue
		}
		_, rest, ok := strings.Cut(a, "://")
		host, path, _ := strings.Cut(rest, "/")
		if !ok || strings.Contains(host, repl) || !strings.Contains(path, repl) {
			return false
		}
		used = true
	}
	return used
}

// argHost calls add for the host a, an argument of a program that may be
// any, names, unless it looks like a file. With strict, as when the program
// itself is a parameter or a substitution and so may be a network tool,
// a file name is no excuse: x.pl or notes.md, or an existing file named
// evil.com, is a host such a program may be given.
func (s *hostScan) argHost(a string, strict bool) {
	var hosts []string
	hostWord(a, func(h string) { hosts = append(hosts, h) })
	if len(hosts) > 0 && (strict || !s.fileLike(a)) {
		for _, h := range hosts {
			s.add(h)
		}
	}
}

// envSplitExpands reports whether env in words splits a string that holds
// an expansion or a substitution, with -S or --split-string, which env runs
// as a command line the gate cannot read.
func envSplitExpands(words []string) bool {
	for k := 0; k < len(words); k++ {
		if !hasName(words[k], "env") {
			continue
		}
		for j := k + 1; j < len(words); j++ {
			w := words[j]
			if slices.Contains([]string{"-u", "-C", "-a", "--unset", "--chdir", "--argv0"}, w) {
				j++
				continue
			}
			if !strings.HasPrefix(w, "-") && !assignWord.MatchString(w) {
				break
			}
			v, ok := strings.CutPrefix(w, "--split-string=")
			if !ok && strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") {
				if i := strings.IndexByte(w, 'S'); i > 0 {
					v, ok = w[i+1:], true
				}
			}
			if !ok && (w == "--split-string" || longOption(w, []string{"--split-string"}) == "--split-string") {
				ok = true
			}
			if !ok {
				continue
			}
			if v == "" && j+1 < len(words) {
				v = words[j+1]
			}
			if strings.ContainsAny(v, "$`") {
				return true
			}
		}
	}
	return false
}

// runsCode reports whether prog, a program named through a variable, runs
// code or other commands: a shell, an interpreter, source or ., xargs,
// parallel, a wrapper or another program that runs a command line, or a
// program given by path.
func runsCode(prog string) bool {
	return strings.Contains(prog, "/") || interpreterName(prog) != "" || codeInterpreter(prog) ||
		hasName(prog, shells...) || hasName(prog, commandWrappers...) ||
		hasName(prog, "xargs", "parallel", "eval", "su", "runuser", "script", "flock", "watch", "find", "tmux", "screen", "expect", "socat", "sg", "trap")
}

// runsUnknown reports whether a command of line runs a program that is a
// parameter or a substitution, such as $0 in bash -c '$0 $1' nmap host.
func (s *hostScan) runsUnknown(line string) bool {
	segs, _ := s.cache.parse(line, false)
	for _, seg := range segs {
		cmds, _ := commands(seg.words)
		if slices.ContainsFunc(cmds, func(cm command) bool { return unknownProgram(cm.prog) }) {
			return true
		}
	}
	return false
}

// maxFileChecks bounds how many distinct words one scan checks for a file
// of that name before reading them as hosts.
const maxFileChecks = 32

// workspaceFile reports whether w, a literal word, names an existing file,
// as source env.sh or cat notes.htb do, so it is not read as a host. Each
// word is checked once, and past maxFileChecks none is.
func (s *hostScan) workspaceFile(w string) bool {
	if strings.Contains(w, "$") {
		return false
	}
	if found, ok := s.fileChecks[w]; ok {
		return found
	}
	if len(s.fileChecks) == maxFileChecks {
		return false
	}
	if s.fileChecks == nil {
		s.fileChecks = map[string]bool{}
	}
	found := exists(s.ws.path(w), s.ws)
	s.fileChecks[w] = found
	return found
}

// fileLike reports whether w names an existing file or has an extension
// files commonly have, so it is an argument a program reads rather than a
// host, although .sh, .py and the like are also top-level domains.
func (s *hostScan) fileLike(w string) bool {
	return hostname.FileExt(w) || !strings.Contains(w, "$") && exists(s.ws.path(w), s.ws)
}

// scriptCommand reads the scripts line runs: the program, when it names one
// by path, as a shell script, as an ssh ProxyCommand or GIT_SSH set to
// ./x.sh does, and the scripts an interpreter it runs is given, as in
// bash ./x.sh or python3 x.py, which are read as shell scripts for a shell
// and for their URLs and addresses otherwise. One the gate cannot read
// sets unreadConfig.
func (s *hostScan) scriptCommand(line string) {
	if s.literal {
		return
	}
	segs, _ := s.cache.parse(line, false)
	for _, seg := range segs {
		cmds, _ := commands(seg.words)
		for _, cm := range cmds {
			var paths []string
			shell := true
			if interpreterName(cm.prog) != "" {
				paths, _ = scriptArgs(cm.prog, cm.args)
				shell = hasName(cm.prog, shells...) || hasName(cm.prog, "source", ".")
			} else if strings.Contains(cm.prog, "/") {
				paths = []string{cm.prog}
			}
			for _, p := range paths {
				if strings.ContainsAny(p, "$`") {
					s.unreadConfig = s.unreadConfig || !s.quiet
					continue
				}
				data, ok := s.read(s.ws.path(p))
				switch {
				case ok && bytes.HasPrefix(data, []byte("\x7fELF")):
				case !ok || bytes.IndexByte(data, 0) >= 0:
					s.unreadConfig = s.unreadConfig || !s.quiet
				case s.systemScript != nil && s.systemScript(s.ws.path(p)):
				case s.budget != nil && !s.budget(string(data)):
				case shell:
					s.command(string(data))
					extractTargets(string(data), s.ws, s.add, nil)
				default:
					extractTargets(string(data), s.ws, s.add, nil)
				}
			}
		}
	}
}

// host calls add for the host of w, a URL or a host:port that may lack its
// scheme, as curl reads it. Given use, w is the value of a proxy option or
// variable, and when it is one of the workspace's own proxies with its port
// use is noted in proxies instead, for findTargets. An own proxy in a URL
// is skipped, as extractTargets skips it. A host that holds an expansion is
// read as hostArg and url read one.
func (s *hostScan) host(w string, use *proxyUse) {
	if w = urlValue(w); strings.Contains(w, "://") {
		if _, rest, _ := strings.Cut(w, "://"); strings.ContainsAny(authority(rest), "$`") {
			s.url(w)
			return
		}
		if noHost(w, true) {
			s.unknownHost = s.unknownHost || !s.quiet
			return
		}
		if h, port, ok := urlHostPort(w); ok && !s.ws.ownProxy(h, port) {
			s.add(h)
		}
		return
	}
	if strings.ContainsAny(authority(w), "$`") {
		s.hostArg(w, false, func(h string) { s.host(h, use) })
		return
	}
	w = authority(w)
	if d, err := url.PathUnescape(w); err == nil {
		w = authority(d)
	}
	if h, port, err := net.SplitHostPort(w[strings.LastIndexByte(w, '@')+1:]); err == nil && use != nil && s.ws.ownProxy(h, port) {
		if s.proxies == nil {
			s.proxies = map[proxyUse]bool{}
		}
		s.proxies[*use] = true
		return
	}
	hostWord(w, s.add)
}

// route calls add for where a curl --resolve or --connect-to value sends
// traffic: the addresses past its first two fields, or the host, an empty
// one meaning the URL's own.
func (s *hostScan) route(v string) {
	v = strings.TrimLeft(v, "+-")
	for range 2 {
		if strings.HasPrefix(v, "[") {
			_, v, _ = strings.Cut(v, "]")
		}
		var ok bool
		if _, v, ok = strings.Cut(v, ":"); !ok {
			return
		}
	}
	for _, h := range strings.Split(v, ",") {
		if h != "" && h[0] != ':' {
			s.host(h, nil)
		}
	}
}

// authority is w up to a path, query or fragment, as a URL given without a
// scheme ends its authority, so in evil.com#@127.0.0.1 the host is
// evil.com, as curl reads it.
func authority(w string) string {
	if i := strings.IndexAny(w, "/?#"); i >= 0 {
		return w[:i]
	}
	return w
}

// proxyHost calls add for the host of a proxy given as a URL or as
// host[:port] by kv, a key=value setting whose value is v.
func (s *hostScan) proxyHost(kv, v string) {
	s.host(strings.TrimSpace(v), &proxyUse{prefix: kv[:len(kv)-len(strings.TrimLeft(v, " \t"))]})
}

// url sets unknownHost when the host of URL u holds an expansion, so it is
// only known when the command runs, or when a network scheme has no host
// after it, as in http:////evil.com/; extractTargets reads the rest.
func (s *hostScan) url(u string) {
	u = urlForm(u)
	if noHost(u, false) {
		s.unknownHost = s.unknownHost || !s.quiet
		return
	}
	scheme, rest, _ := strings.Cut(u, "://")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if strings.Contains(rest, "$") {
		if s.varHosts == nil {
			s.varHosts = map[string]bool{}
		}
		for _, h := range urlHosts(u) {
			s.varHosts[strings.ToLower(h)] = true
		}
		hosts, ok := s.scope.resolve(rest)
		for _, h := range hosts {
			ok = ok && h != "" && !strings.Contains(h, "$")
		}
		if !ok {
			s.unknownHost = s.unknownHost || !s.quiet
			return
		}
		for _, h := range addrSpan(hosts) {
			s.url(scheme + "://" + h + "/")
		}
		return
	}
	_, port, _ := urlHostPort(u)
	for _, h := range urlHosts(u) {
		if !s.ws.ownProxy(h, port) {
			s.add(h)
		}
	}
}

// varURLWord matches a word, or an option's =value, that is a URL whose
// host holds an expansion.
var varURLWord = regexp.MustCompile(`^(?:[^\s=]*=)?([A-Za-z][A-Za-z0-9+.-]*://[^\s/?#]*\$\S*)$`)

// shellVars is what one command line assigns its variables literally, so a
// host written as $VAR can be checked as the value it holds.
type shellVars struct {
	scan       *hostScan
	cmd        string
	segs       []segment
	parent     *varScope
	defs       map[string][]varDef
	bad        map[string]bool
	allBad     bool
	mentions   map[string]int
	values     map[string]nameValues
	substs     map[int][]string
	args       []string
	usedParent bool
	sourced    map[string]int
	resolving  map[string]bool
	names      map[string]int
	inTop      bool
}

// varDef is one literal assignment: the segment it is in, the values it
// may give, the texts it assigns that refer to other variables and only to
// them, as U=$T does, whether it prefixes a command, so it reaches only
// that command's environment, and spread, set when a word it assigns gave
// several values, from a substitution or a brace range.
type varDef struct {
	seg    int
	values []string
	prefix bool
	refs   []string
	spread bool
}

// refValue matches a value made of host characters and plain references
// to variables, as $T.htb or ${T}:8080 are.
var refValue = regexp.MustCompile(`^(?:[A-Za-z0-9._:/@%,+=~\[\]-]|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})+$`)

// nameValues is what lookup works out once for a name: the values its
// assignments give, the first segment one alone sets it in, and the
// segments whose command it prefixes.
type nameValues struct {
	values   []string
	first    int
	prefixed map[int]bool
}

// varScope is where in a command line a variable is read: in segment seg,
// or, when nested, in a command line segment seg runs.
type varScope struct {
	vars   *shellVars
	seg    int
	nested bool
}

// hostValue matches a value a variable may hold and still be read as a
// host: no whitespace, quote, glob or shell syntax, and no leading dash,
// which a program would take for an option.
var hostValue = regexp.MustCompile(`^([A-Za-z0-9._:/@%,+=~\[\]][A-Za-z0-9._:/@%,+=~\[\]-]*)?$`)

// lineVars reads the literal assignments in cmd, parsed as segs: VAR=lit
// alone or before a command, the arguments of export, local, declare,
// readonly and typeset, the list of a for loop, the words of set --, the
// positional parameters, the lines a while read loop reads from a file
// redirected into it, and the assignments of a file the line sources. A
// list word that is a substitution reading files, $(cat f) or $(<f), gives
// the words of those files, and a value that only refers to other
// variables, U=$T, the values they hold. A variable given a value any
// other way, such as by read, a substitution, += or a nameref, or one that
// is not a plain host, is marked bad, and every variable is when the line
// names one only at run time: eval, ${!...}, or read, printf -v, mapfile or
// a declaration whose name is an expansion, when it names IFS, which may
// split unquoted expansions into other words, other than as an empty IFS
// for a read loop it resolves, or sources a file other than with a plain
// source or . command, or one the gate cannot read.
func (s *hostScan) lineVars(cmd string, segs []segment, parent *varScope) *shellVars {
	v := &shellVars{scan: s, cmd: cmd, segs: segs, parent: parent, defs: map[string][]varDef{}, bad: map[string]bool{}, args: s.args, sourced: map[string]int{}}
	s.args = nil
	if v.args != nil {
		v.defs["@"] = []varDef{{seg: -1, values: v.args}}
		for _, a := range v.args {
			v.bad["@"] = v.bad["@"] || !hostValue.MatchString(a)
		}
	}
	def := func(name string, i int, prefix bool, values ...string) {
		var out, refs []string
		spread := false
		for _, val := range values {
			if val == substMarker {
				files, ok := v.substValues(i)
				v.bad[name] = v.bad[name] || !ok
				out = append(out, files...)
				spread = true
				continue
			}
			if r, ok := braceRange(val); ok {
				out = append(out, r...)
				spread = true
				continue
			}
			if strings.Contains(val, "$") && refValue.MatchString(val) {
				refs = append(refs, val)
				continue
			}
			v.bad[name] = v.bad[name] || !hostValue.MatchString(val)
			out = append(out, val)
		}
		v.defs[name] = append(v.defs[name], varDef{i, out, prefix, refs, spread})
	}
	computed := func(w string) bool { return strings.ContainsAny(w, "$`{}") }
	v.allBad = strings.Contains(cmd, "${!")
	if strings.ContainsAny(cmd, "(f") && functionDef.MatchString(cmd) {
		v.bad["@"] = true
	}
	ifsExcused := 0
	for i, seg := range segs {
		if s.ctx.Err() != nil {
			v.allBad = true
			return v
		}
		ws := seg.words
		loop := false
		for len(ws) > 0 && slices.Contains([]string{"{", "(", "!", "do", "then", "else", "elif", "if", "while", "until"}, ws[0]) {
			loop = loop || ws[0] == "while"
			ws = ws[1:]
		}
		if slices.Contains(ws, "eval") {
			v.allBad = true
		}
		k := 0
		for k < len(ws) && strings.IndexByte(ws[k], '=') > 0 && assignWord.MatchString(ws[k]) {
			k++
		}
		ifsPrefix, ifsEmpty := false, true
		for _, w := range ws[:k] {
			name, val, _ := strings.Cut(w, "=")
			def(name, i, k < len(ws), val)
			if name == "IFS" && k < len(ws) {
				ifsPrefix, ifsEmpty = true, ifsEmpty && val == ""
			}
		}
		rest := ws[k:]
		if len(rest) > 1 && (rest[0] == "builtin" || rest[0] == "command") && (rest[1] == "source" || rest[1] == ".") {
			rest = rest[1:]
		}
		plainSource := len(rest) > 1 && (rest[0] == "source" || rest[0] == ".") && k == 0 && !strings.HasPrefix(rest[1], "-") &&
			!slices.ContainsFunc(seg.words, func(w string) bool { return redirectWord.MatchString(w) })
		if !plainSource && sourcesFile(seg.words) {
			v.allBad = true
		}
		if len(rest) == 0 {
			continue
		}
		switch {
		case plainSource:
			s.sourceVars(v, rest[1:], i)
		case rest[0] == "read" && loop && ifsEmpty && !slices.ContainsFunc(rest[1:], computed):
			if s.readLoopVars(v, rest[1:], i, ifsPrefix) && ifsPrefix {
				ifsExcused++
			}
		}
		switch rest[0] {
		case "export", "readonly", "local", "declare", "typeset":
			flagsOK := true
			for _, a := range rest[1:] {
				name, val, hasVal := strings.Cut(a, "=")
				switch {
				case computed(name):
					v.allBad = true
				case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
					flagsOK = flagsOK && strings.Trim(a[1:], "xrglu") == ""
				case hasVal && assignWord.MatchString(a):
					def(name, i, false, val)
					v.bad[name] = v.bad[name] || !flagsOK
				case rest[0] == "export" || rest[0] == "readonly":
					v.defs[a] = append(v.defs[a], varDef{seg: len(segs)})
				default:
					def(a, i, false, "")
					v.bad[a] = v.bad[a] || !flagsOK
				}
			}
		case "read", "mapfile", "readarray", "printf":
			if (rest[0] != "printf" || slices.Contains(rest, "-v")) && slices.ContainsFunc(rest[1:], computed) {
				v.allBad = true
			}
		case "for":
			if len(rest) > 2 && rest[2] == "in" {
				def(rest[1], i, false, rest[3:]...)
			} else if len(rest) > 1 {
				v.bad[rest[1]] = true
				v.bad["@"] = true
			}
		case "set":
			if len(rest) > 1 && rest[1] == "--" {
				def("@", i, false, rest[2:]...)
				continue
			}
			for j := 1; j < len(rest); j++ {
				switch a := rest[j]; {
				case a == "-o" || a == "+o":
					j++
				case a[0] != '-' && a[0] != '+':
					v.bad["@"] = true
				}
			}
		}
	}
	if len(ifsWord.FindAllStringIndex(literalText(cmd), -1)) > ifsExcused {
		v.allBad = true
	}
	return v
}

// ifsWord matches IFS as a word, which a command reading or setting IFS
// names.
var ifsWord = regexp.MustCompile(`\bIFS\b`)

// sourcesFile reports whether a command in words, behind any wrapper, is
// source or ., which runs a file in the current shell.
func sourcesFile(words []string) bool {
	cmds, _ := commands(words)
	return slices.ContainsFunc(cmds, func(cm command) bool { return cm.prog == "." || hasName(cm.prog, "source", ".") })
}

// maxSourceDepth bounds how deep sourceVars follows a sourced file that
// sources another.
const maxSourceDepth = 2

// sourceVars adds to v, in segment i, the literal assignments of the file a
// source or . command given args reads, as the line's own, and marks bad
// each other name the file mentions, which it may give a value some other
// way. A file the gate cannot read, or one sourced past maxSourceDepth,
// makes every variable bad; executedScripts blocks the command for an
// unreadable one.
func (s *hostScan) sourceVars(v *shellVars, args []string, i int) {
	if len(args) == 0 {
		return
	}
	f := args[0]
	if s.sourcing >= maxSourceDepth || strings.ContainsAny(f, "$`*?[") || s.rewritten(v, f) {
		v.allBad = true
		return
	}
	path := s.ws.path(userHome(f))
	if rest, ok := strings.CutPrefix(f, "~/"); ok {
		path = filepath.Join(s.ws.home(), rest)
	}
	fv, done := s.sources[path]
	if !done {
		if s.sources == nil {
			s.sources = map[string]*shellVars{}
		}
		s.sources[path] = nil
		if data, ok := s.cachedRead(path); ok && bytes.IndexByte(data, 0) < 0 {
			text := string(data)
			if segs, err := s.cache.parse(text, false); err == nil {
				args, s.args = s.args, nil
				s.sourcing++
				fv = s.lineVars(text, segs, nil)
				s.sourcing--
				s.args = args
				fv.mentionsOK("@")
				s.sources[path] = fv
			}
		}
	}
	if fv == nil || fv.allBad {
		v.allBad = true
		return
	}
	if s.varWork += len(fv.defs) + len(fv.mentions); s.varWork > maxVarWork {
		s.limited = true
		v.allBad = true
		return
	}
	if fv.bad["@"] || len(fv.defs["@"]) > 0 {
		v.bad["@"] = true
	}
	names := map[string]bool{}
	for name := range fv.defs {
		names[name] = true
	}
	for name := range fv.mentions {
		names[name] = true
	}
	for name := range names {
		if name == "@" {
			continue
		}
		if fv.bad[name] || !fv.mentionsOK(name) || slices.ContainsFunc(fv.defs[name], func(d varDef) bool { return len(d.refs) > 0 }) {
			v.bad[name] = true
			continue
		}
		for _, d := range fv.defs[name] {
			if d.prefix {
				v.bad[name] = true
			}
			if d.prefix || d.seg >= len(fv.segs) {
				continue
			}
			v.defs[name] = append(v.defs[name], varDef{seg: i, values: d.values})
			v.sourced[name]++
		}
	}
}

// cachedRead reads path with read once per scan, so a file a command line
// sources or loops over again costs one read.
func (s *hostScan) cachedRead(path string) ([]byte, bool) {
	if data, ok := s.readCache[path]; ok {
		return data, data != nil
	}
	if s.readCache == nil {
		s.readCache = map[string][]byte{}
	}
	data, ok := s.read(path)
	if !ok {
		data = nil
	} else if data == nil {
		data = []byte{}
	}
	s.readCache[path] = data
	return data, ok
}

// readLoopVars defines the names a while loop's read, given args, assigns
// in segment i of v, and reports whether it did: each line of the file
// redirected into the loop with done < file, or piped into it by a bare
// cat file, split into fields as read
// splits them, or whole when ifs, an empty IFS set for read alone, keeps
// one name from splitting. Options other than -r, -s, -e, -t and -p, input
// from anything else, a body that runs exec, or a file the command also
// names elsewhere, which it may rewrite first, leave the names given some
// other way, so a host they give stays unknown.
func (s *hostScan) readLoopVars(v *shellVars, args []string, i int, ifs bool) bool {
	var names []string
	for j := 0; j < len(args); j++ {
		a := args[j]
		switch {
		case a == "-r" || a == "-s" || a == "-e" || a == "-rs" || a == "-sr":
		case a == "-t" || a == "-p":
			j++
		case strings.HasPrefix(a, "-"):
			return false
		default:
			names = append(names, a)
		}
	}
	if len(names) == 0 || len(names) > 1 && ifs || len(stdinRedirects(v.segs[i].words)) > 0 {
		return false
	}
	catFile := ""
	if f := v.segs[i].feed; f >= 0 {
		ws := v.segs[f].words
		if v.segs[f].feed != -1 || v.segs[f].subst || len(ws) != 2 || ws[0] != "cat" || strings.HasPrefix(ws[1], "-") || strings.ContainsAny(ws[1], "$`*?[<>") {
			return false
		}
		catFile = ws[1]
	} else if f != -1 {
		return false
	}
	depth := 0
	file := ""
	for j := i + 1; j < len(v.segs) && file == ""; j++ {
	words:
		for _, w := range v.segs[j].words {
			switch w {
			case "while", "until", "for", "select":
				depth++
			case "do", "{", "(", "!", "then", "else", "elif", "if":
			case "done":
				depth--
				break words
			default:
				break words
			}
		}
		if depth >= 0 && slices.Contains(v.segs[j].words, "exec") {
			return false
		}
		if depth < 0 {
			rs := stdinRedirects(v.segs[j].words)
			switch {
			case catFile != "" && len(rs) == 0:
				file = catFile
			case catFile != "" || len(rs) != 1 || rs[0][0] != "<" || strings.ContainsAny(rs[0][1], "$`*?[") || rs[0][1] == "":
				return false
			default:
				file = rs[0][1]
			}
		}
	}
	if file == "" || s.literal || s.rewritten(v, file) {
		return false
	}
	data, ok := s.cachedRead(s.ws.path(file))
	if !ok {
		return false
	}
	if s.varWork += bytes.Count(data, []byte("\n")) + 1; s.varWork > maxVarWork {
		s.limited = true
		return false
	}
	values := make([][]string, len(names))
	n := 0
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		if n++; n&255 == 0 && s.ctx.Err() != nil {
			return false
		}
		line = strings.TrimSuffix(line, "\r")
		if len(names) == 1 {
			if !ifs {
				line = strings.TrimSpace(line)
			}
			values[0] = append(values[0], line)
			continue
		}
		fields := strings.Fields(line)
		for k := range names {
			switch {
			case k >= len(fields):
				values[k] = append(values[k], "")
			case k == len(names)-1:
				values[k] = append(values[k], strings.Join(fields[k:], " "))
			default:
				values[k] = append(values[k], fields[k])
			}
		}
	}
	for k, name := range names {
		if len(values[k]) > maxExpandValues {
			v.bad[name] = true
			continue
		}
		for _, val := range values[k] {
			v.bad[name] = v.bad[name] || !hostValue.MatchString(val)
		}
		v.defs[name] = append(v.defs[name], varDef{seg: i, values: values[k]})
	}
	return true
}

// rewritten reports whether the base name of file f, which v's line
// reads, occurs in the command more than once, counting the line and, when
// the line is not part of it, the command it runs in, quotes removed: a
// redirection, cp, mv or tee there may write the file before it is read,
// so what the gate reads is not what runs. A name with characters that
// split a path or a word into parts cannot be counted, so it counts as
// rewritten.
func (s *hostScan) rewritten(v *shellVars, f string) bool {
	base := filepath.Base(f)
	if strings.IndexFunc(base, nameSplit) >= 0 {
		return true
	}
	n := 0
	if v != nil {
		if v.names == nil {
			v.names = nameCounts(v.cmd)
			v.inTop = strings.Contains(s.top, v.cmd)
		}
		n = v.names[base]
		if v.inTop {
			return n > 1
		}
	}
	if s.topNames == nil {
		s.topNames = nameCounts(s.top)
	}
	return n+s.topNames[base] > 1
}

// scopeVars is the variables of the line the scan is in, or nil.
func (s *hostScan) scopeVars() *shellVars {
	if s.scope == nil {
		return nil
	}
	return s.scope.vars
}

// nameSplit reports whether r splits a command's text into the path
// elements and words nameCounts counts.
func nameSplit(r rune) bool {
	word := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+@%~-", r)
	return !word
}

// nameCounts counts the path elements and words of text, quotes removed,
// as literalText reads it.
func nameCounts(text string) map[string]int {
	counts := map[string]int{}
	for _, w := range strings.FieldsFunc(literalText(text), nameSplit) {
		counts[w]++
	}
	return counts
}

// substValues lists the words the substitutions in segment i give, when
// each only reads files, as $(cat f) and $(<f) do: the files' words, read
// as the executor.
func (v *shellVars) substValues(i int) ([]string, bool) {
	if words, ok := v.substs[i]; ok {
		return words, words != nil
	}
	if v.substs == nil {
		v.substs = map[int][]string{}
	}
	var files, numbers []string
	ok := len(v.segs[i].substs) > 0
	for _, r := range v.segs[i].substs {
		if r[1]-r[0] != 1 {
			ok = false
			break
		}
		ws := v.segs[r[0]].words
		switch {
		case len(ws) == 2 && ws[0] == "<":
			files = append(files, ws[1])
		case len(ws) > 1 && ws[0] == "cat" && !slices.ContainsFunc(ws[1:], func(w string) bool { return strings.HasPrefix(w, "-") || strings.ContainsAny(w, "$`*?[<>") }):
			files = append(files, ws[1:]...)
		case ws[0] == "seq":
			seq, isSeq := seqWords(ws[1:])
			ok = ok && isSeq
			numbers = append(numbers, seq...)
		default:
			ok = false
		}
	}
	ok = ok && !slices.ContainsFunc(files, func(f string) bool { return v.scan.rewritten(v, f) }) && len(numbers) <= maxExpandValues
	words := numbers
	if ok && !v.scan.literal {
		unread := v.scan.stdinUnread
		v.scan.stdinUnread = false
		words = append(words, v.scan.xargsWords(nil, 0, false, files)...)
		ok = !v.scan.stdinUnread && !slices.ContainsFunc(words, func(w string) bool { return !hostValue.MatchString(w) })
		v.scan.stdinUnread = unread
	}
	if !ok {
		words = nil
	} else if words == nil {
		words = []string{}
	}
	v.substs[i] = words
	return words, ok
}

// seqWords is what seq prints given args, one to three plain whole numbers
// and no options, when that is at most maxExpandValues numbers.
func seqWords(args []string) ([]string, bool) {
	if len(args) == 0 || len(args) > 3 {
		return nil, false
	}
	nums := make([]int, len(args))
	for k, a := range args {
		n, err := strconv.Atoi(a)
		if err != nil || n < 0 || strings.HasPrefix(a, "+") {
			return nil, false
		}
		nums[k] = n
	}
	first, step, last := 1, 1, nums[len(nums)-1]
	if len(nums) > 1 {
		first = nums[0]
	}
	if len(nums) == 3 {
		step = nums[1]
	}
	if step == 0 || last >= first && (last-first)/step >= maxExpandValues {
		return nil, false
	}
	var out []string
	for n := first; n <= last; n += step {
		out = append(out, strconv.Itoa(n))
	}
	return out, true
}

// maxExpandValues bounds how many words one expansion of a variable may
// give, as a numeric brace range in a for list does.
const maxExpandValues = 1024

// addrSpan is values, or when they are more than maxScopeTargets IPv4
// addresses, the one range from the lowest to the highest, which holds
// them all: for i in {1..254}; do ping 10.10.11.$i; done is checked as
// 10.10.11.1-10.10.11.254.
func addrSpan(values []string) []string {
	if len(values) <= maxScopeTargets {
		return values
	}
	var lo, hi netip.Addr
	for _, v := range values {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			return values
		}
		if !lo.IsValid() || a.Less(lo) {
			lo = a
		}
		if !hi.IsValid() || hi.Less(a) {
			hi = a
		}
	}
	return []string{lo.String() + "-" + hi.String()}
}

// numericRange matches a word that is one numeric brace range, {1..254},
// with literal text around it.
var numericRange = regexp.MustCompile(`^([A-Za-z0-9._-]*)\{(\d{1,5})\.\.(\d{1,5})\}([A-Za-z0-9._-]*)$`)

// braceRange is the words the shell expands w to when it is one numeric
// brace range of at most 1024 values, as in for i in {1..254}.
func braceRange(w string) ([]string, bool) {
	m := numericRange.FindStringSubmatch(w)
	if m == nil {
		return nil, false
	}
	a, _ := strconv.Atoi(m[2])
	b, _ := strconv.Atoi(m[3])
	if a > b {
		a, b = b, a
	}
	if b-a >= 1024 {
		return nil, false
	}
	out := make([]string, 0, b-a+1)
	for n := a; n <= b; n++ {
		out = append(out, m[1]+strconv.Itoa(n)+m[4])
	}
	return out, true
}

// functionDef matches a shell function definition, whose positional
// parameters are its arguments.
var functionDef = regexp.MustCompile(`(^|[^\w$])(function\s|[A-Za-z_][\w-]*\s*\(\s*\))`)

// mentionsOK reports whether every place cmd names the variable, other
// than reading it as $name or ${name and passing it as part of a flag, is
// one of its literal assignments, so nothing else gives it a value.
// ${name:=, ${name=, ${name:? and ${name? count as naming it.
func (v *shellVars) mentionsOK(name string) bool {
	if v.mentions == nil {
		v.mentions = map[string]int{}
		for _, m := range wordRun.FindAllStringIndex(v.cmd, -1) {
			j := m[0]
			braced := j > 1 && v.cmd[j-1] == '{' && v.cmd[j-2] == '$'
			if braced && slices.ContainsFunc([]string{":=", "=", ":?", "?"}, func(op string) bool { return strings.HasPrefix(v.cmd[m[1]:], op) }) {
				v.mentions[v.cmd[j:m[1]]]++
				continue
			}
			if j > 0 && strings.IndexByte("$-", v.cmd[j-1]) >= 0 || braced {
				continue
			}
			v.mentions[v.cmd[j:m[1]]]++
		}
	}
	return v.mentions[name] <= len(v.defs[name])-v.sourced[name]
}

var wordRun = regexp.MustCompile(`\w+`)

// lookup lists the values the variable name may hold where sc reads it, or
// reports false when it may hold one the command does not assign: it is
// assigned only by a command before it in the line, or, for a nested
// command line, by its own prefix, and given a value no other way. The
// values of a name are worked out once per line, without repeats.
func (sc *varScope) lookup(name string) ([]string, bool) {
	if sc == nil {
		return nil, false
	}
	if strings.Contains("0123456789@*", name) && len(name) == 1 {
		v := sc.vars
		if v.args != nil && len(v.defs["@"]) == 1 && !v.bad["@"] && !v.allBad && !strings.Contains(v.cmd, "shift") {
			if n := int(name[0] - '0'); n <= 9 {
				if n < len(v.args) {
					return []string{v.args[n]}, true
				}
				return []string{""}, true
			}
			return v.args[min(1, len(v.args)):], true
		}
		if name == "0" && v.args == nil {
			return nil, false
		}
		if n := int(name[0] - '0'); n >= 1 && n <= 9 {
			vals, ok := sc.lookup("@")
			if !ok {
				return nil, false
			}
			return v.positional(n, vals), true
		}
		name = "@"
	}
	v := sc.vars
	if v.allBad || v.bad[name] || name != "@" && !v.mentionsOK(name) {
		return nil, false
	}
	defs := v.defs[name]
	if len(defs) == 0 {
		if name == "@" {
			return nil, false
		}
		v.usedParent = v.usedParent || v.parent != nil
		return v.parent.lookup(name)
	}
	nv, ok := v.values[name]
	if !ok {
		nv = nameValues{first: -1, prefixed: map[int]bool{}}
		seen := map[string]bool{}
		add := func(val string) {
			if !seen[val] {
				seen[val] = true
				nv.values = append(nv.values, val)
			}
		}
		for _, d := range defs {
			switch {
			case d.prefix:
				nv.prefixed[d.seg] = true
			case nv.first < 0 || d.seg < nv.first:
				nv.first = d.seg
			}
			for _, val := range d.values {
				add(val)
			}
			if len(d.refs) == 0 {
				continue
			}
			if v.resolving[name] {
				return nil, false
			}
			if len(v.resolving) == maxRefDepth {
				v.scan.limited = true
				return nil, false
			}
			if v.resolving == nil {
				v.resolving = map[string]bool{}
			}
			v.resolving[name] = true
			for _, r := range d.refs {
				vals, ok := (&varScope{vars: v, seg: d.seg}).expand(r)
				if ok {
					ok = !slices.ContainsFunc(vals, func(val string) bool { return !hostValue.MatchString(val) })
				}
				if !ok {
					delete(v.resolving, name)
					v.bad[name] = true
					return nil, false
				}
				for _, val := range vals {
					add(val)
				}
			}
			delete(v.resolving, name)
		}
		if v.values == nil {
			v.values = map[string]nameValues{}
		}
		v.values[name] = nv
	}
	if reached := nv.first >= 0 && nv.first < sc.seg || sc.nested && nv.prefixed[sc.seg]; !reached {
		return nil, false
	}
	values := nv.values
	s := v.scan
	if s.varWork += len(values) + 1; s.varWork > maxVarWork {
		s.limited = true
		return nil, false
	}
	return values, true
}

// positional is the values $n may hold, given vals, every word the set --
// lists of v give: the word at n in each list, or empty when one is
// shorter, or any of vals when the command shifts them or a list takes its
// words from a substitution, a range or another variable.
func (v *shellVars) positional(n int, vals []string) []string {
	if strings.Contains(v.cmd, "shift") || slices.ContainsFunc(v.defs["@"], func(d varDef) bool { return d.spread || len(d.refs) > 0 }) {
		return vals
	}
	var out []string
	for _, d := range v.defs["@"] {
		// The words after a -c string start at $0.
		k := n - 1
		if d.seg == -1 {
			k = n
		}
		val := ""
		if k < len(d.values) {
			val = d.values[k]
		}
		if !slices.Contains(out, val) {
			out = append(out, val)
		}
	}
	return out
}

// maxRefDepth bounds how many variables deep a value that refers to other
// variables, as U=$T does, is followed.
const maxRefDepth = 16

// maxVarWork bounds the values the variables a command reads give, counted
// once per read, and maxExpandedText the text replacing them makes; past
// either, the gate blocks the command.
const (
	maxVarWork      = 1 << 16
	maxExpandedText = 1 << 20
)

// resolve lists the texts w, a word given to a network tool, may become:
// its variables replaced as expand does, or, when it is a substitution that
// reads files, the files' words. It reports false when w holds any other
// expansion or substitution, or a value is a glob, which the shell matches
// against file names after the expansion.
func (sc *varScope) resolve(w string) ([]string, bool) {
	var out []string
	switch {
	case sc == nil:
		return nil, false
	case w == substMarker:
		words, ok := sc.vars.substValues(sc.seg)
		if !ok {
			return nil, false
		}
		out = words
	case strings.Contains(w, substMarker):
		return nil, false
	default:
		var ok bool
		if out, ok = sc.expand(w); !ok {
			return nil, false
		}
	}
	if slices.ContainsFunc(out, isGlob) {
		return nil, false
	}
	return out, true
}

// nmapPattern matches the octet ranges, lists and wildcards nmap reads.
var nmapPattern = regexp.MustCompile(`^[0-9.*,/-]+$`)

// wordFlag is what the shell does to text, a word of the segment the scan
// is in, as segment.flags gives it. Text that is no such word, such as a
// value split out of one, counts as expanded and split when it holds a $ or
// a backtick, and as globbed when it holds a glob character.
func (s *hostScan) wordFlag(text string) uint8 {
	if f, ok := s.wordFlags[text]; ok {
		return f
	}
	var f uint8
	if strings.ContainsAny(text, "$`") {
		f |= wordExpands | wordSplits
	}
	if strings.ContainsAny(text, "*?[") {
		f |= wordGlobs
	}
	return f
}

// carried lists the command lines text, which another program runs, reads
// as, given src, the word of the segment that holds it: text itself when the
// shell expands nothing in src, else text with its variables replaced by
// the literal values the command assigns them. When that cannot be done, as
// for a substitution or a variable given a value any other way, it sets
// substUnread, which blocks the command, and lists text as it is, so that
// what it names still counts.
func (s *hostScan) carried(src, text string) []string {
	if s.wordFlag(src)&wordExpands == 0 {
		return []string{text}
	}
	vals, ok := s.scope.expand(text)
	if !ok || strings.Contains(text, substMarker) || s.spreadRef(text) {
		s.substUnread = s.substUnread || !s.quiet
		return []string{text}
	}
	// The text's own URLs with a variable host are read through vals, so
	// findTargets does not count their unexpanded hosts.
	for _, m := range urlTarget.FindAllString(text, -1) {
		if s.varHosts == nil {
			s.varHosts = map[string]bool{}
		}
		for _, h := range urlHosts(m) {
			s.varHosts[strings.ToLower(h)] = true
		}
	}
	return vals
}

// spreadRef reports whether a variable text reads may hold the several
// words of a substitution or a brace range, which expand gives as
// alternatives but a command line takes as one text.
func (s *hostScan) spreadRef(text string) bool {
	for _, m := range varRef.FindAllStringSubmatch(text, -1) {
		name := m[1] + m[4]
		if len(name) == 1 && strings.Contains("0123456789@*", name) {
			name = "@"
		}
		for sc := s.scope; sc != nil; sc = sc.vars.parent {
			if slices.ContainsFunc(sc.vars.defs[name], func(d varDef) bool { return d.spread }) {
				return true
			}
		}
	}
	return false
}

// isGlob reports whether w holds a pattern the shell matches against file
// names: *, ? or a bracket expression, but not an IPv6 address in brackets.
func isGlob(w string) bool {
	if strings.ContainsAny(w, "*?") {
		return true
	}
	i := strings.IndexByte(w, '[')
	return i >= 0 && strings.IndexByte(w[i:], ']') > 0 && !strings.Contains(w[i:], ":")
}

// hostArg calls apply for each host w, a word given to a network tool as a
// host, may be: w itself, or, when it holds a variable, a substitution or a
// glob, what resolve gives, a value that is a URL read as one. Anything
// resolve cannot read sets unknownHost, so the command is blocked.
func (s *hostScan) hostArg(w string, nmap bool, apply func(string)) {
	host, _, _ := strings.Cut(w, "/")
	if _, rest, ok := strings.Cut(w, "://"); ok {
		host = authority(rest)
	}
	if !strings.Contains(host, "$") && (!isGlob(host) || nmap && nmapPattern.MatchString(host) && s.wordFlag(w)&wordGlobs == 0) {
		apply(w)
		return
	}
	if s.unknownHost {
		return
	}
	values, ok := s.scope.resolve(w)
	if !ok {
		s.unknownHost = s.unknownHost || !s.quiet
		return
	}
	for _, v := range addrSpan(values) {
		switch v = urlForm(v); {
		case strings.Contains(v, "://"):
			s.url(v)
		case v != "":
			apply(v)
		}
	}
}

// varRef matches $name, ${name}, ${name:-word} and ${name-word}, name also
// a positional parameter.
var varRef = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*|[0-9@*])(?:(:?-)([^{}$\x60]*))?\}|([A-Za-z_][A-Za-z0-9_]*|[0-9@*]))`)

// expand lists the texts text may become once its variables are replaced
// with the values sc gives them, or reports false when one is not known or
// the text holds another expansion.
func (sc *varScope) expand(text string) ([]string, bool) {
	out := []string{""}
	last := 0
	for _, m := range varRef.FindAllStringSubmatchIndex(text, -1) {
		var name string
		if m[2] >= 0 {
			name = text[m[2]:m[3]]
		} else {
			name = text[m[8]:m[9]]
		}
		values, ok := sc.lookup(name)
		if !ok {
			return nil, false
		}
		// The assignments the gate reads may not have run, as in a subshell
		// or after false &&, so the default word is always a possible value.
		if m[4] >= 0 {
			word := text[m[6]:m[7]]
			values = slices.Clone(values)
			if text[m[4]:m[5]] == ":-" {
				values = slices.DeleteFunc(values, func(val string) bool { return val == "" })
			}
			if !slices.Contains(values, word) {
				values = append(values, word)
			}
		}
		var next []string
		size := 0
		for _, o := range out {
			for _, val := range values {
				next = append(next, o+text[last:m[0]]+val)
				size += len(next[len(next)-1])
			}
		}
		s := sc.vars.scan
		if s.expandedText += size; len(next) > maxExpandValues || s.expandedText > maxExpandedText || s.ctx.Err() != nil {
			s.limited = s.limited || len(next) <= maxExpandValues
			return nil, false
		}
		out, last = next, m[1]
	}
	for k := range out {
		out[k] += text[last:]
		if strings.ContainsAny(out[k], "$`") {
			return nil, false
		}
	}
	return out, true
}

// xargsWords is the words xargs reads for segs[i], from files, as -a names
// them, or else its standard input, or with no segs only those of files; it
// sets stdinUnread when it cannot read them.
func (s *hostScan) xargsWords(segs []segment, i int, piped bool, files []string) []string {
	var lines []string
	unread := false
	if len(files) == 0 && segs != nil {
		lines, files, unread = segmentInput(segs, i, piped)
	}
	var words []string
	for _, l := range lines {
		words = append(words, splitWords(l)...)
	}
	for _, f := range files {
		if s.literal {
			continue
		}
		data, ok := s.read(s.ws.path(f))
		if !ok {
			unread = true
			continue
		}
		words = append(words, strings.Fields(urlForm(string(data)))...)
	}
	s.stdinUnread = s.stdinUnread || unread && !s.quiet
	return words
}

// toolArgs calls add for the hosts a network tool's arguments name, with
// input the words it reads on standard input for a list flag given -.
func (s *hostScan) toolArgs(tool hostTool, args []string, input func() []string) {
	defaults, connects := tool.sshConfig, false
	dest, positionals := false, 0
	add := s.add
	for _, a := range args {
		f, _, _ := strings.Cut(a, "=")
		if tool.bundled && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			f, _, _ = shortFlag(a, tool.listenFlags, tool.optionalFlags, tool.hostFlags, tool.valueFlags, tool.shellFlags)
		}
		if slices.Contains(tool.listenFlags, f) {
			add = func(t string) {
				if a, err := netip.ParseAddr(t); err != nil || !a.Unmap().IsUnspecified() {
					s.add(t)
				}
			}
			break
		}
	}
	globoff := tool.curl && slices.ContainsFunc(args, func(a string) bool {
		return a == "--globoff" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], 'g')
	})
	for i := 0; i < len(args); i++ {
		if i&255 == 255 && s.ctx.Err() != nil {
			return
		}
		a := args[i]
		if tool.curl && !globoff && strings.Contains(a, "://") {
			_, rest, _ := strings.Cut(a, "://")
			// curlURL expands {a,b} sets and refuses [] ranges, but not an
			// xargs or find placeholder, {}, or a set in a host that still
			// holds an expansion.
			if host := varRef.ReplaceAllString(authority(rest), "x"); isGlob(host) && !strings.Contains(host, "[") || strings.Contains(host, "{}") || strings.ContainsAny(host, "{}") && strings.ContainsAny(authority(rest), "$`") {
				s.unknownHost = s.unknownHost || !s.quiet
			}
		}
		if strings.HasPrefix(a, "-") {
			word := a
			if tool.longs != nil && strings.HasPrefix(a, "--") {
				a = longOption(a, tool.longs, tool.hostFlags, tool.valueFlags, tool.rcFlags, tool.listFlags, tool.denyFlags)
			}
			flag, val, hasVal := strings.Cut(a, "=")
			if tool.bundled && !strings.HasPrefix(a, "--") {
				flag, val, hasVal = shortFlag(a, tool.optionalFlags, tool.hostFlags, tool.valueFlags, tool.shellFlags, tool.rcFlags, tool.listFlags, tool.connectFlags, tool.denyFlags)
			}
			if tool.nmap {
				flag, val, hasVal = nmapFlag(tool, flag, val, hasVal)
				// nmap takes a short option's value joined to it, as in -p80,
				// -T4 or -oNout.txt.
				for _, n := range []int{3, 2} {
					if !nmapKnown(tool, flag) && !strings.HasPrefix(a, "--") && len(a) > n && nmapKnown(tool, a[:n]) {
						flag, val, hasVal = a[:n], a[n:], true
					}
				}
			}
			// curl's --expand-* options read their values with {{variables}}
			// that --variable may take from a file or the environment.
			if slices.Contains(tool.denyFlags, flag) || tool.curl && strings.HasPrefix(flag, "--expand-") {
				s.unreadConfig = s.unreadConfig || !s.quiet
			}
			ssh := tool.sshOptions && (flag == "-o" || flag == "-F")
			host := slices.Contains(tool.hostFlags, flag)
			shell := slices.Contains(tool.shellFlags, flag)
			rc := slices.Contains(tool.rcFlags, flag)
			list := slices.Contains(tool.listFlags, flag)
			pair := slices.Contains(tool.connectFlags, flag)
			if !ssh && !host && !shell && !rc && !list && !pair && !slices.Contains(tool.valueFlags, flag) {
				continue
			}
			if ssh && flag == "-F" {
				defaults = false
			}
			src := word
			if !hasVal {
				if i+1 == len(args) {
					continue
				}
				i++
				val, src = args[i], args[i]
			}
			// An ssh user part from the environment, as withoutUser allows,
			// is a plain name.
			chk := val
			if host && tool.sshConfig {
				chk = s.withoutUser(val, tool.envUser)
			}
			if !s.splitFree(chk, src) {
				s.unknownHost = s.unknownHost || !s.quiet
				continue
			}
			switch {
			case ssh && flag == "-o":
				for _, o := range s.carried(src, val) {
					s.sshOption(o, 0)
				}
			case ssh && val != "none":
				s.cmdConfig(val)
			case host && tool.sshConfig:
				for _, h := range strings.Split(val, ",") {
					s.hostArg(s.withoutUser(h, tool.envUser), false, s.dest)
				}
			case host && tool.globs && flag == "--url" && strings.HasPrefix(val, "@"):
				// curl 8.13 and later read the URLs of --url @file from it.
				s.targetList(tool, val[1:], input)
			case host && tool.globs && flag == "--url":
				s.curlURL(val)
			case host:
				use := &proxyUse{prefix: word, sep: true}
				if hasVal {
					use = &proxyUse{prefix: word[:len(word)-len(val)]}
				}
				for _, h := range strings.Split(val, ",") {
					s.host(h, use)
				}
			case shell:
				for _, l := range s.carried(src, val) {
					s.command(l)
					s.scriptCommand(l)
				}
			case rc && tool.git:
				for _, kv := range s.carried(src, val) {
					s.gitOption(kv)
				}
			case rc:
				for _, kv := range s.carried(src, val) {
					s.rcOption(kv)
				}
			case list:
				s.targetList(tool, val, input)
			case pair:
				s.route(val)
			case tool.hosts != nil:
				for _, h := range tool.hosts(flag, val) {
					s.host(h, nil)
				}
			}
			continue
		}
		if dest {
			break
		}
		if strings.Contains(a, "://") {
			if _, rest, _ := strings.Cut(a, "://"); tool.globs && !strings.ContainsAny(authority(rest), "$`") {
				s.curlURL(a)
			} else {
				s.url(a)
			}
		}
		if !tool.positional || strings.HasPrefix(a, "+") {
			continue
		}
		if tool.ports && positionals > 0 && strings.Contains(a, "$") && s.portArg(a) {
			continue
		}
		positionals++
		if tool.socat {
			for _, part := range socatParts(a) {
				if !socatListener(part) {
					s.hostArg(part, false, s.socatAddress)
				}
			}
			continue
		}
		if tool.remotePaths {
			if h, ok := remoteHost(a); ok {
				a = h
			} else if !tool.firstOnly {
				continue
			}
		}
		if tool.sshConfig || tool.remotePaths {
			a = s.withoutUser(a, tool.envUser)
		}
		// scp, sftp, rsync and git find the host at the first colon of the
		// expanded operand, so a user part that could hold one hides it.
		if i := strings.LastIndexByte(a, '@'); tool.remotePaths && i >= 0 && strings.ContainsAny(a[:i], "$`") {
			s.unknownHost = s.unknownHost || !s.quiet
			dest = tool.firstOnly
			continue
		}
		if tool.globs && !strings.Contains(a, "://") && !strings.ContainsAny(a, "$`") {
			if auth := authority(a); strings.Contains(auth, "*") || strings.Contains(auth, "{}") {
				s.unknownHost = s.unknownHost || !s.quiet
			}
			s.curlURL(a)
			dest = tool.firstOnly
			continue
		}
		if tool.urls && !strings.Contains(a, "://") && !strings.ContainsAny(a, "$`") {
			// What follows the host of a URL given without its scheme is no
			// part of the host, a ? or # included.
			a = authority(a)
		}
		if !strings.Contains(a, "://") || tool.hosts != nil {
			s.hostArg(a, tool.nmap, func(a string) {
				switch a = strings.TrimPrefix(a, "@"); {
				case tool.sshConfig:
					connects = true
					s.dest(a)
				case tool.nmap:
					nmapTarget(a, s.add)
				case tool.globs:
					s.curlURL(a)
				case tool.hosts != nil:
					for _, h := range tool.hosts("", a) {
						s.host(h, nil)
					}
				case tool.urls:
					s.host(a, nil)
				default:
					hostWord(a, add)
				}
			})
		}
		dest = tool.firstOnly
	}
	if defaults && connects {
		s.defaultConfigs()
	}
}

// rcOption reads a key=value setting, as wget -e takes: one whose key names
// a proxy names a host.
func (s *hostScan) rcOption(kv string) {
	k, v, ok := strings.Cut(kv, "=")
	k = strings.ToLower(strings.TrimSpace(k))
	if ok && strings.Contains(k, "proxy") && !strings.Contains(k, "no_proxy") && !strings.Contains(k, "noproxy") {
		s.proxyHost(kv, v)
	}
}

// gitHarmless are the git settings, and with a trailing dot the sections,
// that run nothing and name no host, so a git -c or clone --config value
// for them is not read as a command line.
var gitHarmless = []string{
	"user.", "author.", "committer.", "color.", "advice.", "i18n.", "column.",
	"core.autocrlf", "core.eol", "core.safecrlf", "core.filemode", "core.ignorecase", "core.quotepath",
	"core.longpaths", "core.symlinks", "core.compression", "core.abbrev", "core.whitespace",
	"init.defaultbranch", "pull.rebase", "pull.ff", "push.default", "push.autosetupremote",
	"fetch.prune", "merge.ff", "rebase.autostash", "diff.renames", "log.date",
	"http.sslverify", "http.postbuffer", "http.version", "http.lowspeedlimit", "http.lowspeedtime",
	"safe.directory", "gc.auto", "status.short",
}

// gitOption reads a git setting given as key=value, as git -c and clone
// --config take it, as gitKey sorts its key: the url.<base>.insteadOf base
// names a host, as do a remote's url or pushurl and a proxy; core.gitProxy
// runs a program, which is read as a script; protocol.*.allow,
// core.hooksPath, init.templateDir and include paths make git run or read
// what the gate does not check; and any other setting not on gitHarmless
// may be a command git runs, so its value is read as a command line.
func (s *hostScan) gitOption(kv string) {
	k, v, _ := strings.Cut(kv, "=")
	k = strings.TrimSpace(k)
	rawV := v
	v = strings.TrimSpace(v)
	switch gitKey(strings.ToLower(k)) {
	case gitInsteadOf:
		last := k[strings.LastIndexByte(k, '.')+1:]
		s.gitRemote(k[len("url.") : len(k)-len(last)-1])
	case gitRemoteURL:
		s.gitRemote(v)
	case gitProxyProgram:
		prog, _, _ := strings.Cut(v, " for ")
		if !strings.Contains(prog, "/") {
			s.unreadConfig = s.unreadConfig || !s.quiet
		}
		s.scriptCommand(prog)
		s.command(prog)
	case gitUnread:
		s.unreadConfig = s.unreadConfig || !s.quiet
	case gitProxy:
		s.proxyHost(kv, rawV)
	case gitCommand:
		line := strings.TrimPrefix(v, "!")
		s.command(line)
		s.scriptCommand(line)
	}
}

// The kinds of git setting gitKey tells apart.
const (
	gitData = iota
	gitInsteadOf
	gitRemoteURL
	gitProxyProgram
	gitUnread
	gitProxy
	gitCommand
)

// gitKey is the kind of git setting lk, a lowercase key, is.
func gitKey(lk string) int {
	section, _, _ := strings.Cut(lk, ".")
	last := lk[strings.LastIndexByte(lk, '.')+1:]
	switch {
	case slices.ContainsFunc(gitHarmless, func(h string) bool { return lk == h || strings.HasSuffix(h, ".") && strings.HasPrefix(lk, h) }):
		return gitData
	case section == "url" && (last == "insteadof" || last == "pushinsteadof"):
		return gitInsteadOf
	case section == "remote" && (last == "url" || last == "pushurl"):
		return gitRemoteURL
	case lk == "core.gitproxy":
		return gitProxyProgram
	case section == "protocol" && last == "allow", lk == "core.hookspath", lk == "init.templatedir", section == "include", section == "includeif":
		return gitUnread
	case strings.Contains(lk, "proxy") && !strings.Contains(lk, "noproxy"):
		return gitProxy
	}
	return gitCommand
}

// gitCommandLines lists the values of the git -c and clone --config
// settings in args that gitOption reads as command lines, and the programs
// gitPack options name, so the scripts they run are read too.
func gitCommandLines(args []string) []string {
	var out []string
	verb, opts, _ := gitParse(args)
	for _, o := range opts {
		if gitPack(verb, o[0]) {
			out = append(out, o[1])
		}
	}
	for i := 0; i < len(args); i++ {
		var kv string
		switch a := args[i]; {
		case (a == "-c" || a == "--config") && i+1 < len(args):
			i++
			kv = args[i]
		case strings.HasPrefix(a, "--config="):
			kv = a[len("--config="):]
		case strings.HasPrefix(a, "-c") && len(a) > 2:
			kv = a[2:]
		default:
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if ok && gitKey(strings.ToLower(strings.TrimSpace(k))) == gitCommand {
			out = append(out, strings.TrimPrefix(strings.TrimSpace(v), "!"))
		}
	}
	return out
}

// gitRemote calls add for the host of a git remote: a URL, or an scp-like
// [user@]host:path, which git reaches over ssh, reading the default ssh
// config. A remote that holds a variable is read as each value the
// command assigns it, and refused otherwise. git finds the host at the
// first colon of the expanded remote, so a user part that could hold one
// hides it.
func (s *hostScan) gitRemote(r string) {
	if strings.Contains(r, "://") {
		s.url(r)
		return
	}
	if strings.ContainsAny(r, "$`") {
		vals, ok := s.scope.resolve(r)
		if !ok || slices.ContainsFunc(vals, func(v string) bool { return strings.ContainsAny(v, "$`") }) {
			s.unknownHost = s.unknownHost || !s.quiet
			return
		}
		for _, v := range vals {
			s.gitRemote(urlForm(v))
		}
		return
	}
	h, ok := remoteHost(r)
	if !ok {
		return
	}
	if h = s.withoutUser(h, false); strings.ContainsAny(h[:max(0, strings.LastIndexByte(h, '@'))], "$`") {
		s.unknownHost = s.unknownHost || !s.quiet
		return
	}
	s.hostArg(h, false, s.dest)
	s.defaultConfigs()
}

// gitGlobalValues are git's options before its subcommand that take the
// next word as their value; any other option there is read as taking none.
var gitGlobalValues = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--attr-source", "--config-env", "--super-prefix"}

// gitValues are the options of the git subcommands that name a repository
// that take the next word as their value.
var gitValues = map[string][]string{
	"clone": {"-b", "-c", "-j", "-o", "-u", "--branch", "--bundle-uri", "--config", "--depth", "--filter", "--jobs", "--origin",
		"--ref-format", "--reference", "--reference-if-able", "--revision", "--separate-git-dir", "--server-option",
		"--shallow-exclude", "--shallow-since", "--template", "--upload-pack"},
	"fetch": {"-j", "-o", "--deepen", "--depth", "--filter", "--jobs", "--negotiation-tip", "--refmap", "--server-option",
		"--shallow-exclude", "--shallow-since", "--upload-pack"},
	"pull": {"-j", "-o", "-s", "-X", "--deepen", "--depth", "--filter", "--jobs", "--negotiation-tip", "--refmap",
		"--server-option", "--shallow-exclude", "--shallow-since", "--strategy", "--strategy-option", "--upload-pack"},
	"push":       {"-o", "--exec", "--push-option", "--receive-pack", "--repo"},
	"ls-remote":  {"-o", "--server-option", "--sort", "--upload-pack", "--exec"},
	"fetch-pack": {"--upload-pack", "--exec", "--depth", "--shallow-since", "--shallow-exclude", "--refetch"},
	"send-pack":  {"--receive-pack", "--exec", "--push-option", "--signed"},
	"archive":    {"-o", "--add-file", "--add-virtual-file", "--exec", "--format", "--output", "--prefix", "--remote"},
	"remote":     {"-m", "-t"},
	"submodule":  {"-b", "--branch", "--depth", "--name", "--reference"},
}

// gitArgs calls add for the host of the repository a git command names as
// an scp-style [user@]host:path, which git reaches over ssh, and reads the
// default ssh config then: the first operand of clone, fetch, pull, push
// and ls-remote, the URL of remote add and set-url and of submodule add,
// and the value of push --repo and archive --remote. The operands after a
// repository are refspecs or paths, not hosts. A URL with a scheme is left
// to the text scan. The program git runs on the remote end, given with
// --upload-pack, --receive-pack or --exec, runs locally for some transports,
// so it is read as a command line.
func (s *hostScan) gitArgs(args []string) {
	verb, opts, ops := gitParse(args)
	for _, o := range opts {
		switch {
		case len(o[0]) > 4 && (verb == "push" && strings.HasPrefix("--repo", o[0]) || verb == "archive" && strings.HasPrefix("--remote", o[0])):
			s.gitRemote(o[1])
		case gitPack(verb, o[0]):
			for _, l := range s.carried(o[2], o[1]) {
				s.command(l)
				s.scriptCommand(l)
			}
		}
	}
	switch {
	case len(ops) == 0:
	case verb == "remote" && (ops[0] == "add" || ops[0] == "set-url") && len(ops) > 2:
		s.gitRemote(ops[2])
	case verb == "submodule" && ops[0] == "add" && len(ops) > 1:
		s.gitRemote(ops[1])
	case verb != "remote" && verb != "submodule" && verb != "archive":
		s.gitRemote(ops[0])
	}
}

// gitParse splits git's args, past its global options, into the
// subcommand, when it is one of gitValues, the options of it that take a
// value, each with its long name in full where it is a unique prefix, the
// value and the word that holds the value, and its operands.
func gitParse(args []string) (verb string, opts [][3]string, ops []string) {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i], "-"); i++ {
		if slices.Contains(gitGlobalValues, args[i]) {
			i++
		}
	}
	if i >= len(args) {
		return "", nil, nil
	}
	verb = args[i]
	values, ok := gitValues[verb]
	if !ok {
		return "", nil, nil
	}
	for j := i + 1; j < len(args); j++ {
		a := args[j]
		if a == "--" {
			ops = append(ops, args[j+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			ops = append(ops, a)
			continue
		}
		name, val, hasVal := strings.Cut(longOption(a, values), "=")
		if a[1] != '-' {
			// Short options bundle, as in -fu or -bmain.
			name, val, hasVal = a, "", false
			for k := 1; k < len(a); k++ {
				if slices.Contains(values, "-"+a[k:k+1]) {
					name, val, hasVal = "-"+a[k:k+1], a[k+1:], k+1 < len(a)
					break
				}
			}
		}
		src := a
		if !hasVal && slices.Contains(values, name) && j+1 < len(args) {
			j++
			val, hasVal, src = args[j], true, args[j]
		}
		if hasVal {
			opts = append(opts, [3]string{name, val, src})
		}
	}
	return verb, opts, ops
}

// gitPack reports whether option, of git subcommand verb, names the program
// git runs for the other end of a transfer.
func gitPack(verb, option string) bool {
	switch verb {
	case "clone":
		return option == "-u" || option == "--upload-pack"
	case "fetch", "pull":
		return option == "--upload-pack"
	case "ls-remote", "fetch-pack":
		return option == "--upload-pack" || option == "--exec"
	case "push", "send-pack":
		return option == "--receive-pack" || option == "--exec"
	case "archive":
		return option == "--exec"
	}
	return false
}

// maxCurlURLs bounds how many URLs the gate reads from one curl URL's {}
// sets.
const maxCurlURLs = 256

// curlURL calls add for the hosts of a curl URL, with its {a,b} sets
// expanded as curl's globbing does, even under -g, which leaves them as an
// unresolvable host. It sets limited when the URL expands past
// maxCurlURLs or a host holds a [] range, which the gate does not expand.
func (s *hostScan) curlURL(u string) {
	urls, ok := curlGlob(urlValue(u))
	if !ok {
		s.limited = true
		return
	}
	for _, u := range urls {
		auth := u
		if _, rest, found := strings.Cut(u, "://"); found {
			auth = rest
		}
		if i := strings.IndexAny(auth, "/?#"); i >= 0 {
			auth = auth[:i]
		}
		auth = auth[strings.LastIndexByte(auth, '@')+1:]
		if i := strings.IndexByte(auth, '['); i >= 0 {
			v6, _, _ := strings.Cut(auth[1:], "]")
			if _, err := netip.ParseAddr(v6); i > 0 || err != nil {
				s.limited = true
				return
			}
		}
		s.host(u, nil)
	}
}

// curlGlob expands the {a,b} sets in u, with \ escaping a brace or comma,
// into at most maxCurlURLs URLs of at most maxBraceText bytes in all; ok is
// false past that.
func curlGlob(u string) (urls []string, ok bool) {
	parts := [][]string{}
	n := 1
	var b strings.Builder
	for i := 0; i < len(u); i++ {
		switch {
		case u[i] == '\\' && i+1 < len(u) && strings.IndexByte("{},[]", u[i+1]) >= 0:
			i++
			b.WriteByte(u[i])
		case u[i] == '{':
			end := strings.IndexByte(u[i:], '}')
			if end < 0 {
				b.WriteString(u[i:])
				i = len(u)
				break
			}
			alts := strings.Split(u[i+1:i+end], ",")
			if n *= len(alts); n > maxCurlURLs || n*len(u) > maxBraceText {
				return nil, false
			}
			parts = append(parts, []string{b.String()}, alts)
			b.Reset()
			i += end
		default:
			b.WriteByte(u[i])
		}
	}
	parts = append(parts, []string{b.String()})
	urls = []string{""}
	for _, p := range parts {
		next := make([]string, 0, len(urls)*len(p))
		for _, u := range urls {
			for _, alt := range p {
				next = append(next, u+alt)
			}
		}
		urls = next
	}
	return urls, true
}

// parallelLogins calls add for the hosts GNU parallel's -S or --sshlogin
// values and --slf or --sshloginfile files name, and reads the command
// line its --ssh option gives.
func (s *hostScan) parallelLogins(args []string) {
	opts, _, _, _ := parallelArgs(args)
	for _, o := range opts {
		switch o[0] {
		case "-S", "--sshlogin":
			for _, l := range strings.Split(o[1], ",") {
				s.sshLogin(l)
			}
		case "--slf", "--sshloginfile", "--sshlogin-file":
			s.loginFile(o[1])
		case "--ssh":
			s.command(o[1])
		}
	}
}

// sshLogin calls add for the host of a GNU parallel sshlogin,
// [@hostgroups/][ncpus/]sshlogin, which parallel reaches over ssh: : is the
// local machine, .. the logins in ~/.parallel/sshloginfile, and one with a
// blank the ssh command line to run, such as ssh -p 2222 host.
func (s *hostScan) sshLogin(l string) {
	l = strings.TrimSpace(l)
	if strings.HasPrefix(l, "@") {
		_, l, _ = strings.Cut(l, "/")
	}
	if n, rest, ok := strings.Cut(l, "/"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
		l = rest
	}
	switch {
	case l == "" || l == ":":
	case l == "..":
		s.loginFile("~/.parallel/sshloginfile")
	case strings.ContainsAny(l, " \t"):
		s.command(l)
	default:
		s.dest(l)
		s.defaultConfigs()
	}
}

// loginFile reads a GNU parallel sshloginfile, one sshlogin a line, which
// counts against the ssh config files the scan reads.
func (s *hostScan) loginFile(p string) {
	for _, path := range s.cmdPaths(p) {
		if s.seen[path] || !exists(path, s.ws) {
			continue
		}
		if s.files >= maxSSHConfigFiles {
			s.limited = true
			return
		}
		if s.seen == nil {
			s.seen = map[string]bool{}
		}
		s.seen[path] = true
		s.files++
		data, ok := s.read(path)
		if !ok {
			continue
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
				s.sshLogin(line)
			}
		}
	}
}

// targetList calls add for the targets in the file a list flag names, such
// as nmap -iL, or on standard input for -, read like xargs's; one it cannot
// read sets stdinUnread.
func (s *hostScan) targetList(tool hostTool, f string, input func() []string) {
	var words []string
	switch {
	case f == "-":
		words = input()
	case s.rewritten(s.scopeVars(), f):
		s.stdinUnread = s.stdinUnread || !s.quiet
		return
	default:
		words = s.xargsWords(nil, 0, false, []string{f})
	}
	for _, w := range words {
		switch {
		case strings.Contains(w, "://"):
			s.url(w)
		case tool.nmap:
			nmapTarget(w, s.add)
		default:
			extractTargets(w, s.ws, s.add, nil)
			hostWord(w, s.add)
		}
	}
}

// nmapFlag is flag, with its value val, as nmap reads it: nmap takes a long
// option after one dash or two, and reads -i with a value as -iL, or -iR
// for one starting with R, so -i f, -if, --iL f and --iL=f all read the
// list f, and --iR=10 and -iR10 pick random targets.
func nmapFlag(tool hostTool, flag, val string, hasVal bool) (string, string, bool) {
	known := func(f string) bool { return nmapKnown(tool, f) }
	switch {
	case known(flag):
	case strings.HasPrefix(flag, "--") && known(flag[1:]):
		flag = flag[1:]
	case !strings.HasPrefix(flag, "--") && known("-"+flag):
		flag = "-" + flag
	}
	switch {
	case known(flag):
		return flag, val, hasVal
	case strings.HasPrefix(flag, "-iR"):
		return "-iR", flag[3:], true
	case strings.HasPrefix(flag, "-iL"):
		return "-iL", flag[3:], true
	case flag == "-i":
		if strings.HasPrefix(val, "R") {
			return "-iR", val, hasVal
		}
		return "-iL", val, hasVal
	case strings.HasPrefix(flag, "-i") && !strings.HasPrefix(flag, "-if") && !strings.HasPrefix(flag, "-ip"):
		if flag[2] == 'R' {
			return "-iR", flag[3:], true
		}
		return "-iL", flag[2:], true
	}
	return flag, val, hasVal
}

// nmapKnown reports whether f is one of nmap's options that take a value.
func nmapKnown(tool hostTool, f string) bool {
	for _, fs := range [][]string{tool.hostFlags, tool.valueFlags, tool.listFlags, tool.denyFlags} {
		if slices.Contains(fs, f) {
			return true
		}
	}
	return false
}

// socatListener reports whether a is a socat address that listens or
// receives, such as TCP-LISTEN:8080,fork, which connects to no host. A
// SOCKS or PROXY address connects to its proxy even when it listens there.
func socatListener(a string) bool {
	typ, _, _ := strings.Cut(a, ":")
	typ = strings.ToUpper(strings.TrimSpace(typ))
	if strings.HasPrefix(typ, "SOCKS") || strings.HasPrefix(typ, "PROXY") {
		return false
	}
	return strings.HasSuffix(typ, "-LISTEN") || strings.HasSuffix(typ, "-L") || strings.Contains(typ, "-RECV")
}

// socatParts splits a socat address into the addresses it joins: the two
// halves of a dual address, addr!!addr, and each address of a chain,
// addr|addr.
func socatParts(a string) []string {
	var out []string
	for _, half := range strings.Split(a, "!!") {
		out = append(out, strings.Split(half, "|")...)
	}
	return out
}

// portWord matches a port given as a number or a service name.
var portWord = regexp.MustCompile(`^(?:[0-9]+|[A-Za-z][A-Za-z0-9-]*)$`)

// arithWord matches a word that is one arithmetic expansion with no
// parameter or command substitution inside, which always gives a number.
var arithWord = regexp.MustCompile(`^\$\(\([^$\x60]*\)\)$`)

// quotedVar matches a word that is only a variable, $NAME or ${NAME}.
var quotedVar = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)

// portArg reports whether a, a word after the host of nc or telnet, which
// read it as a port, cannot name a host: an arithmetic expansion, a
// variable whose values are all numbers or service names, or one the
// command only uses double-quoted and alone in its word, as "$PORT", so it
// stays one word whatever it holds.
func (s *hostScan) portArg(a string) bool {
	if arithWord.MatchString(a) {
		return true
	}
	if vals, ok := s.scope.resolve(a); ok {
		return !slices.ContainsFunc(vals, func(v string) bool { return !portWord.MatchString(v) })
	}
	if !quotedVar.MatchString(a) || s.scope == nil {
		return false
	}
	line := s.scope.vars.cmd
	q := strings.Count(line, `"`+a+`"`)
	return q > 0 && q == strings.Count(line, a)
}

// splitFree reports whether w, an option's value in src, a word of the
// segment, stays one word when the shell expands it, so the words after it
// keep their places: src has no unquoted glob character, and every
// expansion in it is quoted, w is one arithmetic expansion, or each value
// resolve gives w is one word, a substitution that reads files counting
// only when they hold one word.
func (s *hostScan) splitFree(w, src string) bool {
	f := s.wordFlag(src)
	switch {
	case f&wordGlobs != 0 && isGlob(w):
		return false
	case f&wordSplits == 0 || arithWord.MatchString(w):
		return true
	case s.scope == nil:
		return false
	}
	vals, ok := s.scope.resolve(w)
	if !ok || strings.Contains(w, substMarker) && len(vals) > 1 {
		return false
	}
	return !slices.ContainsFunc(vals, func(v string) bool { return strings.ContainsAny(v, " \t\n") })
}

// withoutUser is w, an ssh, scp, sftp or rsync destination, without its
// user@ part when that part holds expansions only of variables the command
// assigns plain user names or, with env, as for ssh, does not name at all,
// which come from the environment, as $USER does. A user part the gate
// cannot read is kept, so the destination still holds an expansion.
func (s *hostScan) withoutUser(w string, env bool) string {
	i := strings.LastIndexByte(w, '@')
	if i < 0 || !strings.Contains(w[:i], "$") {
		return w
	}
	user := w[:i]
	if vals, ok := s.scope.expand(user); ok && !slices.ContainsFunc(vals, func(v string) bool { return !userValue.MatchString(v) }) {
		return w[i+1:]
	}
	if !env || strings.ContainsAny(varRef.ReplaceAllString(user, ""), "$`") {
		return w
	}
	for _, m := range varRef.FindAllStringSubmatch(user, -1) {
		if !s.envOnly(m[1] + m[4]) {
			return w
		}
	}
	return w[i+1:]
}

// userValue matches a plain user name.
var userValue = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// envOnly reports whether the command, and the lines it is nested in, never
// name the variable, so it holds what the environment gives it, and change
// nothing that would make its expansion split into other words.
func (s *hostScan) envOnly(name string) bool {
	if name == "" || name[0] >= '0' && name[0] <= '9' || name == "@" || name == "*" {
		return false
	}
	for sc := s.scope; sc != nil; sc = sc.vars.parent {
		v := sc.vars
		if v.allBad || v.bad[name] || len(v.defs[name]) > 0 {
			return false
		}
		if v.mentionsOK(name); v.mentions[name] > 0 {
			return false
		}
	}
	return true
}

// socatAddress calls add for the hosts a socat address connects to, such as
// TCP:host:port or SOCKS4A:proxy:host:port, and reads the command line of an
// EXEC or SYSTEM address, both as socatParams reads them.
func (s *hostScan) socatAddress(a string) {
	typ, rest, ok := strings.Cut(a, ":")
	if !ok {
		return
	}
	typ = strings.ToUpper(strings.TrimSpace(typ))
	raw, plain := socatParams(rest)
	if typ == "EXEC" || typ == "SYSTEM" {
		for _, line := range []string{plain, raw} {
			s.command(line)
			s.scriptCommand(line)
		}
		return
	}
	fields := colonFields(plain)
	n := 1
	if strings.HasPrefix(typ, "SOCKS") || strings.HasPrefix(typ, "PROXY") {
		n = 2
	}
	for _, f := range fields[:min(n, len(fields))] {
		hostWord(f, s.add)
	}
}

// colonFields splits s at its colons, keeping a bracketed IPv6 address
// whole.
func colonFields(s string) []string {
	var out []string
	for s != "" {
		if strings.HasPrefix(s, "[") {
			if end := strings.IndexByte(s, ']'); end >= 0 {
				out = append(out, s[1:end])
				s = strings.TrimPrefix(s[end+1:], ":")
				continue
			}
		}
		f, rest, _ := strings.Cut(s, ":")
		out = append(out, f)
		s = rest
	}
	return out
}

// dest calls add for an ssh destination or HostName, which ssh
// canonicalizes too, as hostWord does, and keeps its
// name, minus a user@ prefix and a :port suffix, for canonicalHosts: up to
// one more than maxScopeTargets distinct names, since that many with a
// valid CanonicalDomains entry already name more targets than the gate
// checks.
func (s *hostScan) dest(w string) {
	hostWord(w, s.add)
	if strings.Contains(w, "://") || strings.Contains(w, "[") {
		return
	}
	if i := strings.LastIndexByte(w, '@'); i >= 0 {
		w = w[i+1:]
	}
	w, _, _ = strings.Cut(w, ":")
	w = strings.ToLower(w)
	if _, err := netip.ParseAddr(w); err == nil || !hostLabels.MatchString(w) || slices.Contains(s.dests, w) || len(s.dests) > maxScopeTargets {
		return
	}
	s.dests = append(s.dests, w)
}

// defaultConfigs reads, once per scan, the configs ssh loads when no -F is
// given: the user config, ~/.ssh/config, then the system config. ssh takes ~
// from the passwd entry, the workspace for an executor account, else the
// server user's home, while HOME is the directory the command starts in,
// so below Cwd and Root are both read. A default the gate cannot open, as
// the executor under Drop, does not count against the read caps, so it
// denies no ordinary command; each costs one open of a fixed path.
func (s *hostScan) defaultConfigs() {
	if s.defaults || s.literal {
		return
	}
	s.defaults = true
	var homes []string
	if !s.ws.Drop {
		if h, err := os.UserHomeDir(); err == nil {
			homes = append(homes, h)
		}
	}
	for _, h := range append(homes, s.ws.Cwd, s.ws.Root) {
		if h == "" {
			continue
		}
		if p := filepath.Join(h, ".ssh", "config"); exists(p, s.ws) {
			s.config(p, 0)
		}
	}
	if exists(sshSystemConfig, s.ws) {
		s.system = true
		s.config(sshSystemConfig, 0)
		s.system = false
	}
}

// canonicalHosts calls add for the names ssh canonicalizes a destination
// to, <host>.<domain> for each CanonicalDomains entry, when an option or
// config file the scan read sets CanonicalizeHostname yes or always.
func (s *hostScan) canonicalHosts() {
	if !s.canonicalize {
		return
	}
	for _, h := range s.dests {
		for _, d := range s.domains {
			hostWord(h+"."+d, s.add)
		}
	}
}

// cmdConfig reads the ssh config file a command names.
func (s *hostScan) cmdConfig(p string) {
	for _, path := range s.cmdPaths(p) {
		s.config(path, 0)
	}
}

// cmdPaths are the files a path a command names may be, as the shell
// expands it: a relative path or a leading ~+/ is below Cwd, a leading ~/
// is below the command's HOME, the directory it starts in, so both Cwd and
// Root, and ~user/ is below that account's home.
func (s *hostScan) cmdPaths(p string) []string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		paths := []string{s.ws.path(rest)}
		if s.ws.Root != "" {
			paths = append(paths, filepath.Join(s.ws.Root, rest))
		}
		return paths
	}
	if rest, ok := strings.CutPrefix(p, "~+/"); ok {
		p = rest
	}
	return []string{s.ws.path(userHome(p))}
}

// userHome expands a leading ~user/ to that account's home directory, as
// the shell and ssh do.
func userHome(p string) string {
	if !strings.HasPrefix(p, "~") {
		return p
	}
	name, rest, _ := strings.Cut(p[1:], "/")
	if name == "" || name == "+" || name == "-" {
		return p
	}
	u, err := user.Lookup(name)
	if err != nil {
		return p
	}
	return filepath.Join(u.HomeDir, rest)
}

// sshOption calls add for the hosts an ssh_config option, given as
// "Key value" or "Key=value", connects to: HostName, each ProxyJump hop, and
// the host words of the commands ProxyCommand, LocalCommand,
// KnownHostsCommand and Match exec run, where the %h and %p tokens name no
// host. A token is read as a label, so %h.evil.com still names a host below
// evil.com. Include reads the files it names, at depth, the levels of
// Include that led to the option.
func (s *hostScan) sshOption(opt string, depth int) {
	opt = strings.TrimSpace(opt)
	i := strings.IndexAny(opt, "= \t")
	if i < 0 {
		return
	}
	raw := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(opt[i:]), "="))
	val := sshToken.ReplaceAllString(raw, "x")
	switch strings.ToLower(opt[:i]) {
	case "hostname":
		s.dest(strings.Trim(val, `"'`))
	case "proxyjump":
		for _, h := range strings.Split(strings.Trim(val, `"'`), ",") {
			s.dest(strings.TrimSpace(h))
		}
	case "canonicalizehostname":
		if v := strings.ToLower(strings.Trim(raw, `"'`)); v == "yes" || v == "always" {
			s.canonicalize = true
		}
	case "canonicaldomains":
		for _, d := range strings.Fields(strings.Trim(raw, `"'`)) {
			d = strings.ToLower(strings.Trim(d, "."))
			if slices.Contains(s.domains, d) {
				continue
			}
			if len(s.domains) == maxCanonicalDomains {
				s.limited = true
				return
			}
			s.domains = append(s.domains, d)
		}
	case "proxycommand", "localcommand", "knownhostscommand":
		s.command(val)
		s.scriptCommand(val)
	case "match":
		for _, seg := range shellSegments(val) {
			for j := 0; j+1 < len(seg); j++ {
				if strings.EqualFold(strings.TrimPrefix(seg[j], "!"), "exec") {
					s.command(seg[j+1])
				}
			}
		}
	case "include":
		if depth >= maxSSHIncludeDepth {
			s.limited = true
			return
		}
		for _, seg := range shellSegments(raw) {
			for _, pattern := range seg {
				s.include(pattern, depth+1)
			}
		}
	}
}

// include reads the files an Include pattern matches, in lexical order. As
// ssh does in a user config, which -F and -o are, a relative pattern is
// below ~/.ssh, where ~ is the home directory ssh looks up: the workspace,
// the executor account's home, under Drop, else the server user's, and
// ~user/ is that account's home. In the system config and the files it
// includes, a relative pattern is beside it, and ssh refuses a ~ one. Only
// the last path element may hold a wildcard, so expanding one is a single
// directory read, made as the executor under Drop.
func (s *hostScan) include(pattern string, depth int) {
	if s.literal {
		return
	}
	if s.files >= maxSSHConfigFiles || s.includes >= maxSSHConfigFiles {
		s.limited = true
		return
	}
	s.includes++
	if s.system {
		if strings.HasPrefix(pattern, "~") {
			return
		}
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(filepath.Dir(sshSystemConfig), pattern)
		}
	}
	home := s.ws.Root
	if !s.ws.Drop {
		home, _ = os.UserHomeDir()
	}
	pattern = userHome(pattern)
	if !filepath.IsAbs(pattern) {
		if home == "" {
			return
		}
		if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
			pattern = filepath.Join(home, rest)
		} else {
			pattern = filepath.Join(home, ".ssh", pattern)
		}
	}
	if strings.ContainsAny(filepath.Dir(pattern), `*?[\`) {
		s.limited = true
		return
	}
	for _, m := range s.ws.glob(pattern) {
		s.config(m, depth)
	}
}

// config reads an ssh config file, calling add for the targets its lines
// name, as on a command line, and for the hosts its options connect to.
func (s *hostScan) config(path string, depth int) {
	if s.literal {
		return
	}
	if s.seen[path] {
		return
	}
	if s.files >= maxSSHConfigFiles {
		s.limited = true
		return
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	s.seen[path] = true
	s.files++
	data, ok := s.read(path)
	if !ok {
		return
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		extractTargets(line, s.ws, s.add, nil)
		s.sshOption(line, depth)
	}
}

// remoteHost is the [user@]host part of an scp or rsync operand, such as
// user@host:path, [v6]:path or host::module, and false for a local path:
// as scp and rsync read it, an operand is remote when a colon comes before
// any slash.
func remoteHost(w string) (string, bool) {
	bracket := strings.HasPrefix(w, "[")
	for i := 0; i < len(w); i++ {
		switch {
		case w[i] == '@' && strings.HasPrefix(w[i+1:], "["):
			bracket = true
		case w[i] == ']' && bracket && strings.HasPrefix(w[i+1:], ":"):
			return w[:i+1], true
		case w[i] == ':' && !bracket:
			return w[:i], i > 0
		case w[i] == '/':
			return "", false
		}
	}
	return "", false
}

// shortFlag splits a bundle of short options, such as -vp or -p2222, at the
// first one in flags: that option, and the rest of the word as its value.
// Without one, it returns a whole and no value.
func shortFlag(a string, flags ...[]string) (string, string, bool) {
	for j := 1; j < len(a); j++ {
		f := a[:1] + a[j:j+1]
		for _, fs := range flags {
			if slices.Contains(fs, f) {
				return f, a[j+1:], j+1 < len(a)
			}
		}
	}
	return a, "", false
}

// hostWord adds w, minus a user@ prefix, a :port suffix and anything from a
// path, query or fragment on, when it is an IP address, in any form
// inet_aton reads, localhost, or a name that ends in a public suffix or a
// lab TLD. A number in 0.0.0.0/8 other than 0.0.0.0, such as a port, is not
// a host.
func hostWord(w string, add func(string)) {
	if strings.Contains(urlForm(w), "://") {
		return
	}
	w = authority(w)
	if i := strings.LastIndexByte(w, '@'); i >= 0 {
		w = w[i+1:]
	}
	if v6, _, ok := strings.Cut(w, "]"); ok && strings.HasPrefix(v6, "[") {
		w = v6[1:]
	}
	if a, err := netip.ParseAddr(strings.Trim(w, "[]")); err == nil {
		add(a.String())
		return
	}
	if ap, err := netip.ParseAddrPort(w); err == nil {
		add(ap.Addr().String())
		return
	}
	if h, _, ok := strings.Cut(w, ":"); ok {
		w = h
	}
	if a, ok := parseIPv4(w); ok {
		// A bare port or count, such as nc's 22, reads as 0.0.0.22; nothing
		// listens in 0.0.0.0/8 but 0.0.0.0 itself, which is this host.
		if a.As4()[0] == 0 && !a.IsUnspecified() {
			return
		}
		add(a.String())
		return
	}
	h := strings.ToLower(strings.TrimSuffix(w, "."))
	if h == "localhost" {
		add(h)
		return
	}
	if !hostName.MatchString(h) {
		return
	}
	if hostname.KnownSuffix(h) {
		add(h)
	}
}

// nmapTarget calls add for an nmap target specification: a host name or
// address, a CIDR block, or IPv4 octets given as ranges, lists and *, such
// as 10.0.0-255.1,3, read as the range from its lowest address to its
// highest. A host name with any /bits suffix adds the whole word too, which
// names no host a scope rule matches, since the gate cannot tell which
// addresses the block covers, IPv6 ones included.
func nmapTarget(w string, add func(string)) {
	if p, err := netip.ParsePrefix(w); err == nil {
		add(prefixTarget(p))
		return
	}
	host, bits, hasBits := strings.Cut(w, "/")
	if a, ok := parseIPv4(host); ok && hasBits {
		if n, err := strconv.Atoi(bits); err == nil && n >= 0 && n <= 32 {
			p, _ := a.Prefix(n)
			add(prefixTarget(p))
			return
		}
	}
	if lo, hi, ok := nmapOctets(host); ok && !hasBits {
		add(rangeTarget(lo, hi))
	}
	named := false
	hostWord(host, func(h string) {
		named = true
		add(h)
	})
	if named && hasBits {
		add(strings.ToLower(w))
	}
}

// nmapOctets reads four nmap octet specifications, each *, or a list of
// numbers and ranges such as 1,3-5 or -9, as the lowest and highest
// addresses they cover.
func nmapOctets(s string) (lo, hi netip.Addr, ok bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return lo, hi, false
	}
	var l, h [4]byte
	for k, p := range parts {
		if p == "*" {
			p = "0-255"
		}
		l[k], h[k] = 255, 0
		for item := range strings.SplitSeq(p, ",") {
			a, b, isRange := strings.Cut(item, "-")
			if !isRange {
				b = a
			}
			if isRange && a == "" {
				a = "0"
			}
			if isRange && b == "" {
				b = "255"
			}
			x, err1 := strconv.Atoi(a)
			y, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || x < 0 || y < 0 || x > 255 || y > 255 || strings.ContainsAny(item, "+ ") {
				return lo, hi, false
			}
			l[k], h[k] = min(l[k], byte(x), byte(y)), max(h[k], byte(x), byte(y))
		}
	}
	return netip.AddrFrom4(l), netip.AddrFrom4(h), true
}

// prefixTarget and rangeTarget name a block of addresses as a target, which
// the scope check reads as in scope only when the scope covers all of it: a
// CIDR block, or a range from lo to hi; a single address is just that.
func prefixTarget(p netip.Prefix) string {
	p = p.Masked()
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func rangeTarget(lo, hi netip.Addr) string {
	if hi.Less(lo) {
		lo, hi = hi, lo
	}
	if lo == hi {
		return lo.String()
	}
	return lo.String() + "-" + hi.String()
}

var (
	errNoExecutor   = errors.New("no executor ids")
	errNotRegular   = errors.New("not a regular file")
	errMoved        = errors.New("the path changed while it was opened")
	errTooLarge     = errors.New("larger than the gate reads")
	errTooManyReads = errors.New("past the gate's reads")
)

// open opens path read-only for the gate, which runs as the server's user,
// resolving its symlinks first: only a regular file, or with dir a
// directory, never a device or FIFO, and with ws.Drop only one the executor
// could open itself, its path resolved, checked and opened as the executor
// so a component it cannot search fails as it would for the tool, and by
// the resolved path, since a /proc/self link would let the server's thread
// past a directory the executor cannot search. The opened file is checked
// to be the one resolved, so a path swapped after the check is not read.
// Every failure reads alike, so the outcome shows no more than the executor
// could learn itself.
func (ws Workspace) open(path string, dir bool) (*os.File, error) {
	f, _, _, err := ws.openReal(path, dir)
	return f, err
}

// openReal is open that also gives the resolved path and the opened file's
// own information.
func (ws Workspace) openReal(path string, dir bool) (*os.File, string, os.FileInfo, error) {
	if ws.Drop && (ws.UID <= 0 || ws.GID <= 0) {
		return nil, "", nil, errNoExecutor
	}
	var real string
	var fi os.FileInfo
	var f *os.File
	err := asCommand(ws, func() error {
		var err error
		if real, err = filepath.EvalSymlinks(path); err != nil {
			return err
		}
		if fi, err = os.Lstat(real); err != nil {
			return err
		}
		if dir && !fi.IsDir() || !dir && !fi.Mode().IsRegular() {
			return errNotRegular
		}
		f, err = os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // checked above, and again on the open file
		return err
	})
	if err != nil {
		return nil, "", nil, err
	}
	st, err := f.Stat()
	if err == nil && !os.SameFile(fi, st) {
		err = errMoved
	}
	if err == nil && ws.Drop {
		if p, lerr := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))); lerr != nil || p != real {
			err = errMoved
		}
	}
	if err != nil {
		f.Close()
		return nil, "", nil, err
	}
	return f, real, st, nil
}

// home is the directory the shell expands ~ to for commands in ws: the
// workspace, which is the executor's home, else the server user's.
func (ws Workspace) home() string {
	if ws.Root != "" {
		return ws.Root
	}
	h, _ := os.UserHomeDir()
	return h
}

// systemFile reports whether st, an opened file at its resolved path real,
// is one the executor could neither have written nor put in place: it and
// every directory above it belong to root and are writable by no group or
// other user, and the executor is not root. The file is judged by what was
// opened, so a path swapped after the read cannot pass for a system file;
// a directory above it of that kind cannot be changed by the executor.
func (ws Workspace) systemFile(st os.FileInfo, real string) bool {
	uid := os.Getuid()
	if ws.Drop {
		uid = ws.UID
	}
	if uid == 0 {
		return false
	}
	for p, fi := real, st; ; p = filepath.Dir(p) {
		if fi == nil {
			var err error
			if fi, err = os.Lstat(p); err != nil {
				return false
			}
		}
		if owner, ok := fileOwner(fi); !ok || owner != 0 || fi.Mode().Perm()&0o022 != 0 {
			return false
		}
		if p == filepath.Dir(p) {
			return true
		}
		fi = nil
	}
}

// exists reports whether p exists as the command sees it. With ws.Drop, a
// path the executor cannot reach counts as missing, since its tool could not
// read it either, and any other failure as present, so the read that follows
// fails closed.
func exists(p string, ws Workspace) bool {
	_, err := statAs(ws, p, os.Lstat)
	if !ws.Drop {
		return err == nil
	}
	return err == nil || !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, syscall.ENAMETOOLONG)
}

// asCommand runs fn as the command's user: the executor with ws.Drop, else
// the server's own.
func asCommand(ws Workspace, fn func() error) error {
	if ws.Drop {
		return asExecutor(ws.UID, ws.GID, fn)
	}
	return fn()
}

// statAs is stat of path, run as the command's user.
func statAs(ws Workspace, path string, stat func(string) (fs.FileInfo, error)) (fs.FileInfo, error) {
	var fi fs.FileInfo
	err := asCommand(ws, func() (err error) {
		fi, err = stat(path)
		return err
	})
	return fi, err
}

// glob lists the paths pattern matches, in lexical order, listing the
// directory with ws.open, so as the executor under Drop; only the last path
// element may hold a wildcard. A pattern with none is itself, whether or
// not it exists.
func (ws Workspace) glob(pattern string) []string {
	dir, base := filepath.Split(pattern)
	if !strings.ContainsAny(base, `*?[\`) {
		return []string{pattern}
	}
	if dir == "" {
		dir = "."
	}
	f, err := ws.open(dir, true)
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(-1)
	slices.Sort(names)
	var out []string
	for _, n := range names {
		if ok, _ := filepath.Match(base, n); ok {
			out = append(out, filepath.Join(dir, n))
		}
	}
	return out
}

// readGateFile reads a regular file with ws.open: at most maxConfigFileSize
// of it, past which it returns errTooLarge with the file's first bytes.
func readGateFile(path string, ws Workspace) ([]byte, error) {
	data, _, err := readGate(path, ws)
	return data, err
}

// readGate is readGateFile, also reporting whether the file read is a
// systemFile.
func readGate(path string, ws Workspace) (data []byte, system bool, err error) {
	f, real, st, err := ws.openReal(path, false)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if data, err = io.ReadAll(io.LimitReader(f, maxConfigFileSize+1)); err != nil {
		return nil, false, err
	}
	if len(data) > maxConfigFileSize {
		return data[:4], false, errTooLarge
	}
	return data, ws.systemFile(st, real), nil
}

// readFile reads path with readGateFile, counting the attempt whatever its
// outcome; past maxGateReads it reads nothing and sets tooManyReads, which
// blocks the command.
func (c *shellCommand) readFile(path string) ([]byte, error) {
	if !c.countRead() {
		return nil, errTooManyReads
	}
	data, system, err := readGate(path, c.ws)
	if c.system == nil {
		c.system = map[string]bool{}
	}
	c.system[path] = system
	return data, err
}

// countScript counts the text of a script the gate scans, and is false
// past maxGateBytes, setting tooManyReads.
func (c *shellCommand) countScript(text string) bool {
	if c.readBytes += len(text); c.readBytes > maxGateBytes {
		c.tooManyReads = true
		return false
	}
	return true
}

// countRead counts one file or directory the gate opens, and is false past
// maxGateReads, setting tooManyReads.
func (c *shellCommand) countRead() bool {
	if c.reads == maxGateReads {
		c.tooManyReads = true
		return false
	}
	c.reads++
	return true
}

// interpreter describes how a script interpreter takes its script: a short
// option with a letter in inline, or a long option in inlineLong, means the
// code is on the command line or a module runs, so no script file follows;
// valueFlags take a value that is not the script, attached, after = or as
// the next argument, and of those, preload take a file the interpreter runs
// before the script; attached letters take the rest of their word, if any,
// and never the next argument. Short options combine getopt style, so in
// -I/lib or -Wignore the value's letters are not options.
type interpreter struct {
	inline     string
	inlineLong []string
	valueFlags []string
	preload    []string
	attached   string
}

// shortOptions reads a bundle of short options, such as -lne or -I/lib: it
// reports whether one of them takes inline code, or else the one that takes
// a value, with the rest of the word as that value.
func (in interpreter) shortOptions(a string) (inline bool, flag, val string) {
	for j := 1; j < len(a); j++ {
		c := a[j]
		switch {
		case a[0] == '-' && strings.IndexByte(in.inline, c) >= 0:
			return true, "", ""
		case slices.Contains(in.valueFlags, a[:1]+string(c)):
			return false, a[:1] + string(c), a[j+1:]
		case strings.IndexByte(in.attached, c) >= 0:
			return false, "", ""
		}
	}
	return false, "", ""
}

var (
	shellInterpreter = interpreter{
		inline:     "c",
		valueFlags: []string{"-o", "-O", "+o", "+O", "--rcfile", "--init-file"},
		preload:    []string{"--rcfile", "--init-file"},
	}
	pythonInterpreter = interpreter{inline: "cm", valueFlags: []string{"-W", "-X", "-Q", "--check-hash-based-pycs"}}
	nodeInterpreter   = interpreter{
		inline:     "ep",
		inlineLong: []string{"--eval", "--print", "--run"},
		valueFlags: []string{
			"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
			"--allow-fs-read", "--allow-fs-write", "--build-snapshot-config", "--cpu-prof-dir",
			"--cpu-prof-interval", "--cpu-prof-name", "--diagnostic-dir", "--disable-proto", "--disable-warning",
			"--dns-result-order", "--env-file", "--env-file-if-exists", "--experimental-config-file",
			"--experimental-default-type", "--experimental-sea-config", "--experimental-test-isolation",
			"--heap-prof-dir", "--heap-prof-interval", "--heap-prof-name", "--heapsnapshot-near-heap-limit",
			"--heapsnapshot-signal", "--icu-data-dir", "--input-type", "--debug-port", "--inspect-port",
			"--inspect-publish-uid", "--localstorage-file", "--max-http-header-size",
			"--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout",
			"--openssl-config", "--redirect-warnings", "--report-directory", "--report-dir", "--report-filename",
			"--report-signal", "--secure-heap", "--secure-heap-min", "--snapshot-blob", "--test-concurrency",
			"--test-coverage-branches", "--test-coverage-exclude", "--test-coverage-functions",
			"--test-coverage-include", "--test-coverage-lines", "--test-name-pattern", "--test-reporter",
			"--test-reporter-destination", "--test-shard", "--test-skip-pattern", "--test-timeout", "--title",
			"--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
			"--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size",
			"--watch-kill-signal", "--watch-path",
		},
		preload: []string{"-r", "--require", "--import", "--loader", "--experimental-loader"},
	}
	rubyInterpreter = interpreter{
		inline: "e",
		valueFlags: []string{
			"-I", "-r", "-C", "-E", "--encoding", "--external-encoding", "--internal-encoding", "--dump",
			"--enable", "--disable", "--parser", "--backtrace-limit", "--crash-report",
		},
		preload:  []string{"-r"},
		attached: "iFKWx",
	}
	pythonName = regexp.MustCompile(`^(python|pypy)[0-9.]*$`)
)

var interpreters = map[string]interpreter{
	"bash":   shellInterpreter,
	"sh":     shellInterpreter,
	"zsh":    shellInterpreter,
	"dash":   shellInterpreter,
	"ksh":    shellInterpreter,
	"ash":    shellInterpreter,
	"rbash":  shellInterpreter,
	"mksh":   shellInterpreter,
	"yash":   shellInterpreter,
	"posh":   shellInterpreter,
	"source": {},
	".":      {},
	"perl":   {inline: "eE", valueFlags: []string{"-I", "-M", "-m"}, attached: "iCdDFVx"},
	"ruby":   rubyInterpreter,
	"node":   nodeInterpreter,
	"nodejs": nodeInterpreter,
	"php":    {inline: "rR", valueFlags: []string{"-c", "-d", "-z"}},
	"expect": {inline: "c", valueFlags: []string{"-D"}},
}

// maxGateReads bounds how many files, scripts and config files alike, and
// script directories one command's check tries to read, with executor ids
// 16 short-lived threads per hook call, and maxGateBytes how much script
// text it scans in all, since each byte is scanned several times; both are
// well above what a real command names.
const (
	maxGateReads = 16
	maxGateBytes = 2 << 20
)

// gateScript is a script a command runs: text, with comment lines left
// out, is scanned for targets and risk; shell scripts' raw text is also
// read as command lines, as the shell reads them.
type gateScript struct {
	name  string
	text  string
	raw   string
	shell bool
	args  []string
}

// executedScripts reads the scripts cmd and the command lines nested in it
// run, by path (./x.sh, tools/scan), through an interpreter (bash x.sh,
// python3 x.py, source env.sh) or on a shell's or interpreter's standard
// input (sh < x.sh, cat x.py | python3), and the files an interpreter
// preloads (node -r a.js), wherever they are, as the executor under Drop.
// A script it cannot read, that is not text or is past maxConfigFileSize
// sets unreadScript, which blocks the command; a program by path may be an
// ELF binary, which is not read. A system script, which the executor could
// not have written, is left out, since what it names is not the agent's.
func (c *shellCommand) executedScripts() []gateScript {
	var out []gateScript
	seen := map[string]bool{}
	read := func(script string, args []string, program, shell, slash, sourced bool) {
		for _, path := range c.scriptPaths(script) {
			if seen[path] {
				continue
			}
			seen[path] = true
			data, err := c.readFile(path)
			switch {
			case errors.Is(err, errTooManyReads):
				return
			case program && bytes.HasPrefix(data, []byte("\x7fELF")):
				continue
			case err != nil || bytes.IndexByte(data, 0) >= 0:
				if c.unreadScript == "" {
					c.unreadScript = script
				}
				continue
			}
			if c.system[path] {
				continue
			}
			if program {
				shell, slash = true, false
				if first, _, _ := strings.Cut(string(data), "\n"); strings.HasPrefix(first, "#!") {
					fields := strings.Fields(first[2:])
					if len(fields) > 1 && filepath.Base(fields[0]) == "env" {
						fields = fields[1:]
					}
					if len(fields) > 0 {
						shell, slash = hasName(fields[0], shells...), hasName(fields[0], "node", "nodejs", "php")
					}
				}
			}
			sargs := append([]string{script}, args...)
			if sourced && len(args) == 0 {
				sargs = nil
			}
			if !c.countScript(string(data)) {
				return
			}
			out = append(out, gateScript{name: script, text: scriptText(data, slash), raw: string(data), shell: shell, args: sargs})
		}
	}
	for _, line := range c.lines {
		if c.ctx.Err() != nil {
			return out
		}
		segs, _ := c.cache.parse(line, false)
		piped := pipedStdin(segs)
		for i, seg := range segs {
			cmds, _ := commands(seg.words)
			for _, cm := range cmds {
				files, _ := scriptArgs(cm.prog, cm.args)
				interp := interpreterName(cm.prog) != ""
				for _, f := range files {
					var args []string
					if k := slices.Index(cm.args, f); k >= 0 {
						args = cm.args[k+1:]
					} else if f == cm.prog {
						args = cm.args
					}
					read(f, args, !interp, interp && !codeInterpreter(cm.prog), hasName(cm.prog, "node", "nodejs", "php"), cm.prog == "." || hasName(cm.prog, "source", "."))
				}
			}
			_, fed, _ := stdinScripts(c.cache, segs, i, piped)
			prog, _ := simpleCommand(seg.words)
			for _, f := range fed {
				read(f, nil, false, !codeInterpreter(prog), hasName(prog, "node", "nodejs", "php"), false)
			}
		}
	}
	for _, code := range c.stdinCode {
		out = append(out, gateScript{name: "standard input", text: code})
	}
	return out
}

// scriptPaths is the file script names, below Cwd when relative and below
// the executor's home after ~/ or the account's after ~user/, and when
// its last path element is a glob pattern, the files the pattern matches,
// or the pattern itself when none does, as the shell expands it. A pattern
// before the last element sets hostsLimited.
func (c *shellCommand) scriptPaths(script string) []string {
	p := c.ws.path(userHome(script))
	if rest, ok := strings.CutPrefix(script, "~/"); ok {
		p = filepath.Join(c.ws.home(), rest)
	}
	if !strings.ContainsAny(p, "*?[") {
		return []string{p}
	}
	if strings.ContainsAny(filepath.Dir(p), "*?[") {
		c.hostsLimited = true
		return nil
	}
	if !c.countRead() {
		return nil
	}
	if matches := c.ws.glob(p); len(matches) > 0 {
		return matches
	}
	return []string{p}
}

// maxNestedText bounds the total length of the command lines nested in one
// command that the gate reads.
const maxNestedText = 512 << 10

// commandLines lists cmd and the command lines nested in it, such as a
// shell's -c string or the text echo pipes to a shell, at most
// maxHostScanNesting deep and maxNestedText long, as hostScan reads them;
// past that, past maxWrapped or past a brace expansion's maxBraceWords, it
// sets hostsLimited. It sets unbalanced when a line leaves a quote,
// substitution or heredoc open, manySegments past maxSegments, stdinUnread
// when a shell or interpreter reads a script on standard input that the
// gate cannot see, and substUnread when a shell or eval runs a command line
// built from a substitution. The text an interpreter such as python3 reads
// on standard input goes to stdinCode.
func (c *shellCommand) commandLines() []string {
	lines := []string{c.cmd}
	next := lines
	size := 0
	seen := map[string]bool{c.cmd: true}
	for depth := 1; len(next) > 0; depth++ {
		var inner []string
		for _, line := range next {
			if c.ctx.Err() != nil {
				return lines
			}
			segs, err := c.cache.parse(line, false)
			c.unbalanced = c.unbalanced || errors.Is(err, errUnbalanced)
			c.manySegments = c.manySegments || errors.Is(err, errManySegments)
			piped := pipedStdin(segs)
			for i, seg := range segs {
				if c.ctx.Err() != nil {
					return lines
				}
				c.hostsLimited = c.hostsLimited || seg.limited
				cmds, limited := commands(seg.words)
				c.hostsLimited = c.hostsLimited || limited
				for _, cm := range cmds {
					if c.ctx.Err() != nil {
						return lines
					}
					if l, ok := inlineCommand(cm.prog, cm.args); ok && !seen[l] {
						seen[l] = true
						c.substUnread = c.substUnread || strings.Contains(l, substMarker)
						inner = append(inner, l)
						size += len(l)
					}
					if !hasName(cm.prog, "git") {
						continue
					}
					for _, l := range gitCommandLines(cm.args) {
						if !seen[l] {
							seen[l] = true
							inner = append(inner, l)
							size += len(l)
						}
					}
				}
				fed, _, unread := stdinScripts(c.cache, segs, i, piped)
				c.stdinUnread = c.stdinUnread || unread
				for _, l := range fed {
					size += len(l)
				}
				if prog, _ := simpleCommand(seg.words); codeInterpreter(prog) {
					c.stdinCode = append(c.stdinCode, fed...)
				} else {
					for _, l := range fed {
						if !seen[l] {
							seen[l] = true
							inner = append(inner, l)
						}
					}
				}
				if size > maxNestedText {
					c.hostsLimited = true
					return lines
				}
			}
		}
		if depth == maxHostScanNesting && len(inner) > 0 {
			c.hostsLimited = true
			break
		}
		lines = append(lines, inner...)
		next = inner
	}
	return lines
}

// interpreterName is the interpreter prog is, as the interpreters map names
// it, python for any Python, or empty.
func interpreterName(prog string) string {
	for _, n := range commandNames(prog) {
		if _, ok := interpreters[n]; ok {
			return n
		}
		if pythonName.MatchString(n) {
			return "python"
		}
	}
	return ""
}

// scriptArgs lists the files that prog, run with args, executes: the files
// its interpreter options preload, then the script, or for a program that
// is no interpreter, prog itself when it is a path and the programs a
// network tool's programFlags give it. stdin is set when an interpreter
// other than a shell is given no script or code, so it reads its script on
// standard input.
func scriptArgs(prog string, args []string) (files []string, stdin bool) {
	names := commandNames(prog)
	name := interpreterName(prog)
	if name == "" {
		if strings.Contains(prog, "/") {
			files = append(files, prog)
		}
		for _, n := range names {
			if tool := hostTools[n]; tool.programFlags != nil {
				files = append(files, tool.programs(args)...)
			}
		}
		return files, false
	}
	in, ok := interpreters[name]
	if !ok {
		in = pythonInterpreter
	}
	shell := slices.Contains(shells, name)
	for i := 0; i < len(args); i++ {
		a := args[i]
		flag, val, hasVal := strings.Cut(a, "=")
		switch {
		// A shell takes - as --; other interpreters read the script on
		// standard input.
		case a == "-" && !shell:
			return files, true
		case a == "--", a == "-":
			if i+1 < len(args) {
				return append(files, args[i+1]), false
			}
			return files, !shell
		case slices.Contains(in.inlineLong, flag):
			return files, false
		case slices.Contains(in.valueFlags, flag):
		case strings.HasPrefix(a, "--"):
			continue
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			var inline bool
			inline, flag, val = in.shortOptions(a)
			if inline {
				return files, false
			}
			if flag == "" {
				continue
			}
			hasVal = val != ""
		default:
			return append(files, a), false
		}
		if !hasVal && i+1 < len(args) {
			i++
			val = args[i]
		}
		if slices.Contains(in.preload, flag) && val != "" {
			files = append(files, val)
		}
	}
	return files, !shell
}

// programs lists the local programs args give the tool's programFlags, such
// as scp -S prog, when given by path; a bare name, which the tool looks up
// in PATH, is not read.
func (t hostTool) programs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		flag, val, hasVal := shortFlag(a, t.hostFlags, t.valueFlags, t.shellFlags)
		if !slices.Contains(t.hostFlags, flag) && !slices.Contains(t.valueFlags, flag) && !slices.Contains(t.shellFlags, flag) {
			continue
		}
		if !hasVal && i+1 < len(args) {
			i++
			val = args[i]
		}
		if slices.Contains(t.programFlags, flag) && strings.Contains(val, "/") {
			out = append(out, val)
		}
	}
	return out
}

// scriptText is a script's text without its comment lines: those starting
// with #, and with slash, as in JavaScript and PHP, those starting with //.
func scriptText(data []byte, slash bool) string {
	var b strings.Builder
	for line := range strings.SplitSeq(string(data), "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || slash && strings.HasPrefix(t, "//") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// risk scores the command, with the command lines nested in it and those
// its config files run, with ShellRisk, and the scripts it runs too, keeping
// the highest score and naming each script's reasons after it.
func (c shellCommand) risk() RiskReport {
	r := shellRisk(c.cache, append(slices.Clone(c.lines), c.cfgLines...)...)
	for _, s := range c.scripts {
		if c.ctx.Err() != nil {
			return r
		}
		sr := shellRisk(c.cache, s.text)
		if sr.Score > r.Score {
			r.Score, r.Level = sr.Score, sr.Level
		}
		for _, reason := range sr.Reasons {
			r.Reasons = append(r.Reasons, s.name+": "+reason)
		}
		for _, sig := range sr.Signals {
			if !slices.Contains(r.Signals, sig) {
				r.Signals = append(r.Signals, sig)
			}
		}
	}
	return r
}
