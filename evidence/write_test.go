package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

func TestCreateNewRefusesExistingLink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(dir, "x.meta.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := createNew(root, "x.meta.json", []byte("{}")); err == nil {
		t.Error("createNew wrote through an existing symlink")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Errorf("symlink target overwritten: %q", got)
	}
}

func TestSanitizeFilenamePortable(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		`a<b>c:d"e|f?g*h.txt`,
		"tab\there\x01\x1f\x7f.txt",
		"trailing. . .",
		"name.txt   ",
		"x.meta.json. ",
		"...",
		" . ",
		strings.Repeat("a", 300) + "...",
		strings.Repeat("b", maxFilenameBytes-6) + ".meta.json",
	} {
		got := sanitizeFilename(in)
		if strings.ContainsAny(got, `<>:"|?*/\`) || strings.ContainsFunc(got, unicode.IsControl) {
			t.Errorf("sanitizeFilename(%q) = %q keeps a character Windows refuses", in, got)
		}
		if strings.HasSuffix(got, ".") || strings.HasSuffix(got, " ") {
			t.Errorf("sanitizeFilename(%q) = %q ends in a dot or space", in, got)
		}
		if got == "" || len(got) > maxFilenameBytes || strings.HasSuffix(got, ".meta.json") {
			t.Errorf("sanitizeFilename(%q) = %q", in, got)
		}
	}
}
