package media_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/media"
)

func TestLocalStorageRootSymlinkEscapeRejection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	parent := t.TempDir()
	base := filepath.Join(parent, "storage")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(base, 0o750); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}

	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	// Absolute directory symlink escaping root.
	if err := os.Symlink(outside, filepath.Join(base, "escape")); err != nil {
		t.Fatalf("symlink escape dir: %v", err)
	}
	// Relative directory symlink escaping root.
	if err := os.Symlink(filepath.Join("..", "outside"), filepath.Join(base, "rel_escape")); err != nil {
		t.Fatalf("symlink rel_escape dir: %v", err)
	}
	// File symlink pointing outside root.
	if err := os.Symlink(secretPath, filepath.Join(base, "file_escape.txt")); err != nil {
		t.Fatalf("symlink file_escape: %v", err)
	}
	// Dangling symlink pointing outside root.
	if err := os.Symlink(filepath.Join(outside, "missing.txt"), filepath.Join(base, "dangle.txt")); err != nil {
		t.Fatalf("symlink dangle: %v", err)
	}

	st, err := media.NewLocalStorage(base)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}

	escapeKeys := []string{
		"escape/secret.txt",
		"escape/nested/new.txt",
		"rel_escape/secret.txt",
		"file_escape.txt",
		"dangle.txt",
	}

	for _, key := range escapeKeys {
		key := key
		t.Run(key, func(t *testing.T) {
			if _, err := st.Get(ctx, key); !errors.Is(err, media.ErrInvalidKey) {
				t.Errorf("Get(%q): expected ErrInvalidKey, got %v", key, err)
			}
			if _, err := st.Stat(ctx, key); !errors.Is(err, media.ErrInvalidKey) {
				t.Errorf("Stat(%q): expected ErrInvalidKey, got %v", key, err)
			}
			if err := st.Put(ctx, key, []byte("overwrite"), "text/plain"); !errors.Is(err, media.ErrInvalidKey) {
				t.Errorf("Put(%q): expected ErrInvalidKey, got %v", key, err)
			}
			if err := st.PutStream(ctx, key, bytes.NewReader([]byte("stream")), 6, "text/plain"); !errors.Is(err, media.ErrInvalidKey) {
				t.Errorf("PutStream(%q): expected ErrInvalidKey, got %v", key, err)
			}
			if err := st.Delete(ctx, key); !errors.Is(err, media.ErrInvalidKey) {
				t.Errorf("Delete(%q): expected ErrInvalidKey, got %v", key, err)
			}
		})
	}

	// Verify the outside secret file was neither modified nor deleted.
	gotSecret, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("outside secret was removed or unreadable: %v", err)
	}
	if string(gotSecret) != "top-secret" {
		t.Fatalf("outside secret was modified: got %q", string(gotSecret))
	}
	if _, err := os.Stat(filepath.Join(outside, "missing.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dangling symlink target should not have been created, stat err=%v", err)
	}
}

func TestLocalStorageRootMissingBaseDirLazyCreation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	missingBase := filepath.Join(t.TempDir(), "does-not-exist-yet", "media")

	st, err := media.NewLocalStorage(missingBase)
	if err != nil {
		t.Fatalf("NewLocalStorage on missing dir: %v", err)
	}

	// Constructor must not eagerly create baseDir.
	if _, err := os.Stat(missingBase); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected baseDir not to exist yet, stat err=%v", err)
	}

	// Get and Stat return ErrNotFound; Delete is a no-op returning nil.
	if _, err := st.Get(ctx, "site-1/missing.bin"); !errors.Is(err, media.ErrNotFound) {
		t.Fatalf("Get on missing baseDir: expected ErrNotFound, got %v", err)
	}
	if _, err := st.Stat(ctx, "site-1/missing.bin"); !errors.Is(err, media.ErrNotFound) {
		t.Fatalf("Stat on missing baseDir: expected ErrNotFound, got %v", err)
	}
	if err := st.Delete(ctx, "site-1/missing.bin"); err != nil {
		t.Fatalf("Delete on missing baseDir: expected nil, got %v", err)
	}

	// Invalid key validation still fires before touching the filesystem.
	if _, err := st.Get(ctx, "../escape.bin"); !errors.Is(err, media.ErrInvalidKey) {
		t.Fatalf("Get invalid key on missing baseDir: expected ErrInvalidKey, got %v", err)
	}

	// First Put lazily creates baseDir and stores the object.
	payload := []byte("hello-lazy-root")
	if err := st.Put(ctx, "site-1/hello.txt", payload, "text/plain"); err != nil {
		t.Fatalf("Put on missing baseDir: %v", err)
	}
	rc, err := st.Get(ctx, "site-1/hello.txt")
	if err != nil {
		t.Fatalf("Get after lazy Put: %v", err)
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		t.Fatalf("read returned file after root close: %v", readErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("content mismatch: got %q want %q", got, payload)
	}
}

func TestLocalStorageRootAtomicOverwriteAndTempCleanup(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	base := t.TempDir()
	st, err := media.NewLocalStorage(base)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}

	key := "site-1/nested/asset.bin"
	if err := st.Put(ctx, key, []byte("version-1"), "application/octet-stream"); err != nil {
		t.Fatalf("initial Put: %v", err)
	}

	// Atomic overwrite via PutStream.
	v2 := []byte("version-2-longer-payload")
	if err := st.PutStream(ctx, key, bytes.NewReader(v2), int64(len(v2)), "application/octet-stream"); err != nil {
		t.Fatalf("overwrite PutStream: %v", err)
	}
	size, err := st.Stat(ctx, key)
	if err != nil {
		t.Fatalf("Stat after overwrite: %v", err)
	}
	if size != int64(len(v2)) {
		t.Fatalf("size mismatch: got %d want %d", size, len(v2))
	}
	rc, err := st.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get after overwrite: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, v2) {
		t.Fatalf("overwrite payload mismatch: got %q want %q", got, v2)
	}

	// Failing stream must clean up its temp file and preserve existing target object.
	errBoom := errors.New("simulated stream read error")
	err = st.PutStream(ctx, key, &failingReader{prefix: []byte("partial"), err: errBoom}, -1, "application/octet-stream")
	if !errors.Is(err, errBoom) {
		t.Fatalf("expected wrapped stream error, got %v", err)
	}

	// Existing target must still have v2 intact.
	rc2, err := st.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get after failed overwrite: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(got2, v2) {
		t.Fatalf("existing object corrupted after failed PutStream: got %q want %q", got2, v2)
	}

	// Verify no leftover .overtcms-upload-* temp files remain.
	entries, err := os.ReadDir(filepath.Join(base, "site-1", "nested"))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".overtcms-upload-") {
			t.Fatalf("found leaked temp upload file %q", entry.Name())
		}
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
	err    error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent && len(f.prefix) > 0 {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.err
}
