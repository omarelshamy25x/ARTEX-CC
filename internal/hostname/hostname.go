// Package hostname holds the rules the scope checks share for telling a
// host name in a command from a file name.
package hostname

import (
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// labTLDs are names outside the public suffix list that labs and internal
// networks use for hosts.
var labTLDs = []string{"test", "example", "invalid", "localhost", "local", "localdomain", "internal", "intranet", "lan", "corp", "home", "private", "htb", "thm"}

// KnownSuffix reports whether h, a lowercase dotted name, ends in a public
// suffix or a lab TLD.
func KnownSuffix(h string) bool {
	suffix, icann := publicsuffix.PublicSuffix(h)
	return icann || strings.Contains(suffix, ".") || slices.Contains(labTLDs, h[strings.LastIndexByte(h, '.')+1:])
}

var fileExts = []string{".md", ".py", ".sh", ".txt", ".rb", ".pl", ".js", ".php", ".c", ".go", ".json", ".yml", ".yaml", ".xml", ".html", ".conf", ".log", ".out", ".bak", ".zip", ".mov"}

// FileExt reports whether w has an extension files commonly have, so it is
// more likely a file name than a host, although .sh, .py, .zip and the like
// are also top-level domains.
func FileExt(w string) bool {
	return slices.Contains(fileExts, strings.ToLower(filepath.Ext(w)))
}
