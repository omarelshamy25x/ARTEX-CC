package evidence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSaveRefusesSymlinkedEngagementDir(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	outside := t.TempDir()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.dir, "1")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if ev, err := s.Save(context.Background(), 1, 0, "other", "a.txt", strings.NewReader("a")); err == nil {
		t.Errorf("Save wrote %s through a symlinked engagement directory", ev.ID)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("Save wrote %d files outside the store", len(entries))
	}
}

func TestListRefusesSymlinkedEngagementDir(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	other := testStore(t)
	if _, err := other.Save(context.Background(), 1, 0, "other", "a.txt", strings.NewReader("a")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other.dir, "1"), filepath.Join(s.dir, "1")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if items, _ := s.List(context.Background(), 1, nil); len(items) != 0 {
		t.Errorf("List read %d items through a symlinked engagement directory", len(items))
	}
}

func TestSaveCapsFilenameLength(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	ev, err := s.Save(context.Background(), 1, 0, "other", strings.Repeat("é", 300)+".png", strings.NewReader("a"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Filename) > maxFilenameBytes || !utf8.ValidString(ev.Filename) {
		t.Errorf("filename not capped to %d bytes of UTF-8: %d bytes %q", maxFilenameBytes, len(ev.Filename), ev.Filename)
	}
	if got, err := readAll(s, ev.ID); err != nil || got != "a" {
		t.Errorf("Read = %q, %v", got, err)
	}
}

func TestErrorsOmitDataDir(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	check := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", what)
		} else if strings.Contains(err.Error(), string(filepath.Separator)+"evidence") {
			t.Errorf("%s: error shows the data directory: %v", what, err)
		}
	}

	s := testStore(t)
	if err := os.WriteFile(s.dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Save(ctx, 1, 0, "other", "a.txt", strings.NewReader("a"))
	check("Save with the evidence directory a file", err)
	_, err = s.Get(ctx, "ev0123456789abcdef")
	check("Get with the evidence directory a file", err)
	_, err = s.List(ctx, 1, nil)
	check("List with the evidence directory a file", err)

	s = testStore(t)
	ev, err := s.Save(ctx, 1, 0, "other", "a.txt", strings.NewReader("a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.dir, "1", ev.ID+"_a.txt")); err != nil {
		t.Fatal(err)
	}
	_, err = s.Read(ctx, ev.ID)
	check("Read with no data file", err)
	if err := os.WriteFile(filepath.Join(s.dir, "2"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = s.Save(ctx, 2, 0, "other", "a.txt", strings.NewReader("a"))
	check("Save into a file", err)
	_, err = s.List(ctx, 2, nil)
	check("List of a file", err)
}
