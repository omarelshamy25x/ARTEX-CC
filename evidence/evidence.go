package evidence

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var validKinds = map[string]bool{
	"screenshot":       true,
	"poc_output":       true,
	"request_response": true,
	"config_file":      true,
	"log_extract":      true,
	"other":            true,
}

// ValidKind reports whether kind is a recognized evidence type.
func ValidKind(kind string) bool { return validKinds[kind] }

// Evidence is the metadata for one stored artifact.
type Evidence struct {
	ID           string `json:"id"`
	EngagementID int64  `json:"engagement_id"`
	FindingID    int64  `json:"finding_id"`
	Kind         string `json:"kind"`
	Filename     string `json:"filename"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	CreatedAt    string `json:"created_at"`
}

// Store manages evidence artifacts on disk under a base directory.
type Store struct {
	dir string
}

// NewStore returns a Store rooted at dataDir/evidence.
func NewStore(dataDir string) *Store {
	return &Store{dir: filepath.Join(dataDir, "evidence")}
}

var idPattern = regexp.MustCompile(`^ev[0-9a-f]{16}$`)

// validID reports whether id has the form generateID gives every evidence id.
func validID(id string) bool { return idPattern.MatchString(id) }

func generateID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "ev" + hex.EncodeToString(b), nil
}

func sanitizeFilename(name string) string {
	name = filepath.Base(name)
	name = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\<>:"|?*`, r) || unicode.IsControl(r) {
			return '_'
		}
		return r
	}, name)
	if len(name) > maxFilenameBytes {
		cut := maxFilenameBytes
		for cut > 0 && !utf8.RuneStart(name[cut]) {
			cut--
		}
		name = name[:cut]
	}
	// Windows drops trailing dots and spaces from a name.
	name = strings.TrimRight(name, ". ")
	if stem, ok := strings.CutSuffix(name, ".meta.json"); ok {
		name = stem + "_meta.json"
	}
	if name == "" || name == "." || name == ".." {
		name = "unnamed"
	}
	return name
}

// maxFilenameBytes keeps id_filename.meta.json within the 255 bytes most
// file systems allow in one name.
const maxFilenameBytes = 200

// Save writes an evidence artifact to disk and returns its metadata.
func (s *Store) Save(_ context.Context, engagementID, findingID int64, kind, filename string, data io.Reader) (Evidence, error) {
	if !validKinds[kind] {
		return Evidence{}, fmt.Errorf("invalid evidence kind %q", kind)
	}
	filename = sanitizeFilename(filename)

	id, err := generateID()
	if err != nil {
		return Evidence{}, fmt.Errorf("generate id: %w", err)
	}

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Evidence{}, fmt.Errorf("create evidence directory: %w", pathless(err))
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return Evidence{}, fmt.Errorf("open evidence directory: %w", pathless(err))
	}
	defer root.Close()
	engDir := strconv.FormatInt(engagementID, 10)
	if err := root.MkdirAll(engDir, 0o700); err != nil {
		return Evidence{}, fmt.Errorf("create evidence directory: %w", pathless(err))
	}
	if err := realDir(root, engDir); err != nil {
		return Evidence{}, err
	}

	dataPath := filepath.Join(engDir, id+"_"+filename)
	f, err := root.OpenFile(dataPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return Evidence{}, fmt.Errorf("create evidence file: %w", pathless(err))
	}

	h := sha256.New()
	w := io.MultiWriter(f, h)
	n, copyErr := io.Copy(w, data)
	if closeErr := f.Close(); closeErr != nil && copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = root.Remove(dataPath)
		return Evidence{}, fmt.Errorf("write evidence: %w", pathless(copyErr))
	}

	ev := Evidence{
		ID:           id,
		EngagementID: engagementID,
		FindingID:    findingID,
		Kind:         kind,
		Filename:     filename,
		Size:         n,
		SHA256:       hex.EncodeToString(h.Sum(nil)),
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	metaPath := dataPath + ".meta.json"
	metaData, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		_ = root.Remove(dataPath)
		return Evidence{}, fmt.Errorf("marshal metadata: %w", err)
	}
	if err := createNew(root, metaPath, metaData); err != nil {
		_ = root.Remove(dataPath)
		return Evidence{}, fmt.Errorf("write metadata: %w", pathless(err))
	}

	return ev, nil
}

// createNew writes data to name under root, which must not exist yet, and
// removes what it created when the write fails.
func createNew(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = root.Remove(name)
	}
	return err
}

// Get retrieves the metadata for an evidence artifact by ID.
func (s *Store) Get(_ context.Context, id string) (Evidence, error) {
	root, err := s.openRoot(id)
	if err != nil {
		return Evidence{}, err
	}
	defer root.Close()
	ev, _, err := locate(root, id)
	return ev, err
}

// Read opens the evidence artifact data for reading.
func (s *Store) Read(_ context.Context, id string) (io.ReadCloser, error) {
	root, err := s.openRoot(id)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	ev, metaPath, err := locate(root, id)
	if err != nil {
		return nil, err
	}
	f, err := openRegular(root, strings.TrimSuffix(metaPath, ".meta.json"))
	if err != nil {
		return nil, fmt.Errorf("evidence %s (%s): %w", ev.ID, ev.Filename, err)
	}
	return f, nil
}

// List returns evidence for an engagement, optionally filtered by finding.
func (s *Store) List(_ context.Context, engagementID int64, findingID *int64) ([]Evidence, error) {
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open evidence directory: %w", pathless(err))
	}
	defer root.Close()
	engDir := strconv.FormatInt(engagementID, 10)
	if _, err := root.Lstat(engDir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := realDir(root, engDir); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(root.FS(), engDir)
	if err != nil {
		return nil, fmt.Errorf("list evidence: %w", pathless(err))
	}

	var out []Evidence
	for _, name := range metaNames(entries) {
		f, err := openRegular(root, filepath.Join(engDir, name))
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			continue
		}
		var ev Evidence
		if json.Unmarshal(raw, &ev) != nil || !strings.HasPrefix(name, ev.ID+"_") {
			continue
		}
		if findingID != nil && ev.FindingID != *findingID {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out, nil
}

// Delete removes an evidence artifact and its metadata from disk.
func (s *Store) Delete(_ context.Context, id string) error {
	root, err := s.openRoot(id)
	if err != nil {
		return err
	}
	defer root.Close()
	_, metaPath, err := locate(root, id)
	if err != nil {
		return err
	}
	_ = root.Remove(strings.TrimSuffix(metaPath, ".meta.json"))
	_ = root.Remove(metaPath)
	return nil
}

// openRoot checks id and opens the store's directory, which every path
// derived from id must stay inside.
func (s *Store) openRoot(id string) (*os.Root, error) {
	if !validID(id) {
		return nil, fmt.Errorf("invalid evidence id %q", id)
	}
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("evidence %q not found", id)
	}
	if err != nil {
		return nil, fmt.Errorf("open evidence directory: %w", pathless(err))
	}
	return root, nil
}

// realDir refuses an engagement directory that is a symlink or not a
// directory at all.
func realDir(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return fmt.Errorf("evidence directory %s: %w", name, pathless(err))
	}
	if !info.IsDir() {
		return fmt.Errorf("evidence directory %s is not a regular directory", name)
	}
	return nil
}

// pathless drops the path from a file system error, so that an error a
// caller sees does not show where the data directory is.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// locate finds the metadata file of id in the engagement directories under
// root and returns its path relative to root.
func locate(root *os.Root, id string) (Evidence, string, error) {
	engDirs, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return Evidence{}, "", fmt.Errorf("scan evidence directory: %w", err)
	}
	for _, d := range engDirs {
		if !d.IsDir() || !engagementDir(d.Name()) {
			continue
		}
		entries, err := fs.ReadDir(root.FS(), d.Name())
		if err != nil {
			continue
		}
		for _, name := range metaNames(entries) {
			if !strings.HasPrefix(name, id+"_") {
				continue
			}
			metaPath := filepath.Join(d.Name(), name)
			f, err := openRegular(root, metaPath)
			if err != nil {
				return Evidence{}, "", err
			}
			raw, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				return Evidence{}, "", pathless(err)
			}
			var ev Evidence
			if err := json.Unmarshal(raw, &ev); err != nil {
				return Evidence{}, "", err
			}
			if ev.ID != id {
				continue
			}
			return ev, metaPath, nil
		}
	}
	return Evidence{}, "", fmt.Errorf("evidence %q not found", id)
}

// metaNames lists the metadata files among entries, those with their data
// file beside them. A data file saved under a name ending in .meta.json has
// none, so it is never read as metadata.
func metaNames(entries []fs.DirEntry) []string {
	names := make(map[string]bool, len(entries))
	for _, e := range entries {
		names[e.Name()] = true
	}
	var out []string
	for _, e := range entries {
		if data, ok := strings.CutSuffix(e.Name(), ".meta.json"); ok && names[data] {
			out = append(out, e.Name())
		}
	}
	return out
}

func engagementDir(name string) bool {
	n, err := strconv.ParseInt(name, 10, 64)
	return err == nil && strconv.FormatInt(n, 10) == name
}

// openRegular opens name under root, refusing a symlink or anything else
// that is not a regular file, and a file swapped for another while opening.
func openRegular(root *os.Root, name string) (*os.File, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("%s changed while being opened", name)
	}
	return f, nil
}
