package evidence

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// planted writes name.meta.json and a name symlink to a secret file in dir,
// skipping the test where symlinks cannot be made.
func planted(t *testing.T, dir, name string) {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, name)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".meta.json"), []byte(`{"id":"`+strings.SplitN(name, "_", 2)[0]+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readAll(s *Store, id string) (string, error) {
	rc, err := s.Read(context.Background(), id)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	return string(b), err
}

func TestValidID(t *testing.T) {
	t.Parallel()
	for range 20 {
		id, err := generateID()
		if err != nil {
			t.Fatal(err)
		}
		if !validID(id) {
			t.Fatalf("generated id %q is not valid", id)
		}
	}
	for _, id := range []string{
		"", "ev", "ev_nonexistent", "*", "ev*", "ev?123456789abcdef", "ev[0-9]*",
		"../x", "..", "ev0123456789abcdef/..", "ev0123456789ABCDEF", "ev0123456789abcde",
		"ev0123456789abcdef0", " ev0123456789abcdef", "ev0123456789abcdef\n", `ev0123456789abcde\`,
	} {
		if validID(id) {
			t.Errorf("validID(%q) = true", id)
		}
	}
}

func TestReadRefusesTraversal(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	s := NewStore(filepath.Join(base, "data"))
	ctx := context.Background()
	if _, err := s.Save(ctx, 1, 0, "other", "a.txt", strings.NewReader("a")); err != nil {
		t.Fatal(err)
	}
	planted(t, filepath.Join(base, "plant"), "x_y")

	for _, id := range []string{"../../../plant/x", "../../../plant/*", "../../../plant/x_y.meta.json/.."} {
		if got, err := readAll(s, id); err == nil {
			t.Errorf("Read(%q) = %q, want an error", id, got)
		}
		if _, err := s.Get(ctx, id); err == nil {
			t.Errorf("Get(%q) succeeded, want an error", id)
		}
	}
}

func TestGetRefusesGlobAcrossEngagements(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	ctx := context.Background()
	if _, err := s.Save(ctx, 1, 0, "other", "one.txt", strings.NewReader("engagement one")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(ctx, 2, 0, "other", "two.txt", strings.NewReader("engagement two")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"*", "ev*", "ev????????????????", "ev[0-9a-f]*", "*_one.txt"} {
		if ev, err := s.Get(ctx, id); err == nil {
			t.Errorf("Get(%q) = %s, want an error", id, ev.ID)
		}
		if got, err := readAll(s, id); err == nil {
			t.Errorf("Read(%q) = %q, want an error", id, got)
		}
	}
}

func TestReadRefusesPlantedSymlink(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	id := "ev0123456789abcdef"
	planted(t, filepath.Join(s.dir, "1"), id+"_y")

	if got, err := readAll(s, id); err == nil {
		t.Fatalf("Read followed the data symlink: %q", got)
	}
}

func TestGetRefusesSymlinkedMeta(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	id := "ev0123456789abcdef"
	meta := filepath.Join(t.TempDir(), "meta.json")
	if err := os.WriteFile(meta, []byte(`{"id":"`+id+`","filename":"outside"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	engDir := filepath.Join(s.dir, "1")
	if err := os.MkdirAll(engDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(meta, filepath.Join(engDir, id+"_y.meta.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if ev, err := s.Get(context.Background(), id); err == nil {
		t.Fatalf("Get followed the metadata symlink: %+v", ev)
	}
}

func TestLocateSkipsSymlinkedEngagementDir(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	outside := t.TempDir()
	id := "ev0123456789abcdef"
	if err := os.WriteFile(filepath.Join(outside, id+"_y"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, id+"_y.meta.json"), []byte(`{"id":"`+id+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.dir, "7")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if got, err := readAll(s, id); err == nil {
		t.Fatalf("Read went through a symlinked engagement directory: %q", got)
	}
}

func TestDeleteRefusesTraversalAndGlob(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	s := NewStore(filepath.Join(base, "data"))
	ctx := context.Background()
	ev, err := s.Save(ctx, 1, 0, "other", "keep.txt", strings.NewReader("keep"))
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"v_z", "v_z.meta.json"} {
		if err := os.WriteFile(filepath.Join(victim, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, id := range []string{"../../../victim/v", "../../../victim/*", "*", "ev*"} {
		if err := s.Delete(ctx, id); err == nil {
			t.Errorf("Delete(%q) succeeded, want an error", id)
		}
	}
	for _, name := range []string{"v_z", "v_z.meta.json"} {
		if _, err := os.Lstat(filepath.Join(victim, name)); err != nil {
			t.Errorf("Delete removed %s outside the store: %v", name, err)
		}
	}
	if _, err := s.Get(ctx, ev.ID); err != nil {
		t.Errorf("Delete with a pattern removed stored evidence: %v", err)
	}
}

func TestDeleteLeavesSymlinkTarget(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := "ev0123456789abcdef"
	engDir := filepath.Join(s.dir, "1")
	if err := os.MkdirAll(engDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(engDir, id+"_y")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(engDir, id+"_y.meta.json"), []byte(`{"id":"`+id+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Fatalf("Delete removed the symlink's target: %v", err)
	}
}
