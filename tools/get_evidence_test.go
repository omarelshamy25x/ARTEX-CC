package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/evidence"
)

func TestGetEvidenceRefusesPathsAndPatterns(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	es := evidence.NewStore(filepath.Join(base, "data"))
	ctx := context.Background()
	if _, err := es.Save(ctx, 2, 0, "other", "other.txt", strings.NewReader("other engagement")); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(base, "secret")
	if err := os.WriteFile(secret, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	plant := filepath.Join(base, "plant")
	if err := os.MkdirAll(plant, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plant, "x_y.meta.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(plant, "x_y")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	reg := NewRegistry()
	RegisterEvidenceTools(reg, es, &evidenceMockStore{}, 1, 1, ExecConfig{}, nil)
	tool, _ := reg.Lookup("get_evidence")
	for _, id := range []string{"../../../plant/x", "../../../plant/*", "*", "ev*"} {
		in, _ := json.Marshal(map[string]string{"id": id})
		r, err := tool.Run(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if !r.IsError {
			t.Errorf("get_evidence %q = %s, want an error", id, r.Content)
		}
		for _, leak := range []string{"outside-secret", "other engagement"} {
			if strings.Contains(r.Content, base64.StdEncoding.EncodeToString([]byte(leak))) {
				t.Errorf("get_evidence %q returned %q", id, leak)
			}
		}
	}
}
