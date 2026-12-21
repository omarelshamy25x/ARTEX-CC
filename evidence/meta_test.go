package evidence

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const forgedMeta = `{"id":"evffffffffffffffff","finding_id":99,"filename":"forged","sha256":"forged"}`

func TestSaveFilenameEndingInMetaJSON(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	ctx := context.Background()
	ev, err := s.Save(ctx, 1, 5, "other", "x.meta.json", strings.NewReader(forgedMeta))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(ev.Filename, ".meta.json") {
		t.Errorf("Save kept a filename ending in .meta.json: %q", ev.Filename)
	}
	got, err := s.Get(ctx, ev.ID)
	if err != nil || got != ev {
		t.Errorf("Get = %+v, %v; want %+v", got, err, ev)
	}
	if data, err := readAll(s, ev.ID); err != nil || data != forgedMeta {
		t.Errorf("Read = %q, %v", data, err)
	}
	items, err := s.List(ctx, 1, nil)
	if err != nil || len(items) != 1 || items[0] != ev {
		t.Errorf("List = %+v, %v; want only %+v", items, err, ev)
	}
}

// An artifact saved as x.meta.json before such names were changed keeps its
// data in <id>_x.meta.json, which sorts before its metadata file.
func TestLocateSkipsDataNamedLikeMetadata(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	ctx := context.Background()
	ev := Evidence{ID: "ev0123456789abcdef", EngagementID: 1, FindingID: 5, Kind: "other", Filename: "x.meta.json", Size: int64(len(forgedMeta))}
	engDir := filepath.Join(s.dir, "1")
	if err := os.MkdirAll(engDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(engDir, ev.ID+"_x.meta.json")
	if err := os.WriteFile(data, []byte(forgedMeta), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(data+".meta.json", meta, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := s.Get(ctx, ev.ID)
	if err != nil || got != ev {
		t.Errorf("Get = %+v, %v; want %+v", got, err, ev)
	}
	if got, err := readAll(s, ev.ID); err != nil || got != forgedMeta {
		t.Errorf("Read = %q, %v", got, err)
	}
	items, err := s.List(ctx, 1, nil)
	if err != nil || len(items) != 1 || items[0] != ev {
		t.Errorf("List = %+v, %v; want only %+v", items, err, ev)
	}
}

func TestLocateSkipsMetadataOfAnotherID(t *testing.T) {
	t.Parallel()
	s := testStore(t)
	id := "ev0123456789abcdef"
	engDir := filepath.Join(s.dir, "1")
	if err := os.MkdirAll(engDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engDir, id+"_y"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engDir, id+"_y.meta.json"), []byte(forgedMeta), 0o600); err != nil {
		t.Fatal(err)
	}
	if ev, err := s.Get(context.Background(), id); err == nil {
		t.Errorf("Get(%s) returned metadata for %s", id, ev.ID)
	}
	if items, _ := s.List(context.Background(), 1, nil); len(items) != 0 {
		t.Errorf("List returned metadata filed under another id: %+v", items)
	}
}
