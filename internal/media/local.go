package media

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// LocalStorage implements StorageDriver on the local filesystem using Go's os.Root
// for kernel-enforced path and symlink confinement plus atomic temp-file renames.
type LocalStorage struct {
	baseDir string
}

// NewLocalStorage constructs a LocalStorage rooted at baseDir.
func NewLocalStorage(baseDir string) (*LocalStorage, error) {
	baseDir = strings.TrimSpace(baseDir)
	if baseDir == "" {
		return nil, errors.New("media: local storage base dir must not be empty")
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("media: resolve local storage dir: %w", err)
	}
	return &LocalStorage{baseDir: filepath.Clean(abs)}, nil
}

func (l *LocalStorage) Driver() string {
	return "local"
}

func validateRelKey(key string) (string, error) {
	if err := ValidateStorageKey(key); err != nil {
		return "", err
	}
	rel := filepath.FromSlash(key)
	if filepath.IsAbs(rel) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: key %q escapes storage root", ErrInvalidKey, key)
	}
	return rel, nil
}

func isRootEscapeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrInvalid) || errors.Is(err, syscall.ELOOP) {
		return true
	}
	return strings.Contains(err.Error(), "path escapes from parent")
}

func createTempInRoot(root *os.Root, dir, prefix string) (*os.File, string, error) {
	var buf [16]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, "", fmt.Errorf("media: generate temp file name: %w", err)
		}
		name := prefix + hex.EncodeToString(buf[:])
		rel := name
		if dir != "" && dir != "." {
			rel = filepath.Join(dir, name)
		}
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return f, rel, nil
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return nil, "", err
	}
	return nil, "", errors.New("media: failed to allocate unique temp file")
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

func (l *LocalStorage) Put(ctx context.Context, key string, data []byte, contentType string) error {
	return l.PutStream(ctx, key, bytes.NewReader(data), int64(len(data)), contentType)
}

func (l *LocalStorage) PutStream(ctx context.Context, key string, r io.Reader, _ int64, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	relKey, err := validateRelKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(l.baseDir, 0o750); err != nil {
		return fmt.Errorf("media: create storage root: %w", err)
	}
	root, err := os.OpenRoot(l.baseDir)
	if err != nil {
		return fmt.Errorf("media: open storage root: %w", err)
	}
	defer func() { _ = root.Close() }()

	parentDir := filepath.Dir(relKey)
	if parentDir != "." {
		if err := root.MkdirAll(parentDir, 0o750); err != nil {
			if isRootEscapeErr(err) {
				return fmt.Errorf("%w: %v", ErrInvalidKey, err)
			}
			return fmt.Errorf("media: create storage dir: %w", err)
		}
	}

	if fi, err := root.Lstat(relKey); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: key %q targets a symbolic link", ErrInvalidKey, key)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		if isRootEscapeErr(err) {
			return fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		return fmt.Errorf("media: stat target object: %w", err)
	}

	tmp, tmpRel, err := createTempInRoot(root, parentDir, ".overtcms-upload-")
	if err != nil {
		if isRootEscapeErr(err) {
			return fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		return fmt.Errorf("media: create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpRel)
		}
	}()

	if _, err := io.Copy(tmp, &ctxReader{ctx: ctx, r: r}); err != nil {
		_ = tmp.Close()
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return fmt.Errorf("media: write temp file: %w", err)
	}
	if err := ctx.Err(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("media: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("media: close temp file: %w", err)
	}
	if err := root.Rename(tmpRel, relKey); err != nil {
		if isRootEscapeErr(err) {
			return fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		return fmt.Errorf("media: atomic rename: %w", err)
	}
	cleanup = false
	return nil
}

func (l *LocalStorage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	relKey, err := validateRelKey(key)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(l.baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("media: open storage root: %w", err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(relKey)
	if err != nil {
		if isRootEscapeErr(err) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("media: open local object: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("media: stat local object: %w", err)
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, ErrNotFound
	}
	return f, nil
}

func (l *LocalStorage) ReadHead(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return []byte{}, nil
	}
	rc, err := l.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("media: read head: %w", err)
	}
	return data, nil
}

func (l *LocalStorage) Stat(ctx context.Context, key string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	relKey, err := validateRelKey(key)
	if err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(l.baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("media: open storage root: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Stat(relKey)
	if err != nil {
		if isRootEscapeErr(err) {
			return 0, fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("media: stat local object: %w", err)
	}
	if info.IsDir() {
		return 0, ErrNotFound
	}
	return info.Size(), nil
}

func (l *LocalStorage) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	relKey, err := validateRelKey(key)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(l.baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("media: open storage root: %w", err)
	}
	defer func() { _ = root.Close() }()

	if fi, err := root.Lstat(relKey); err != nil {
		if isRootEscapeErr(err) {
			return fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("media: stat local object: %w", err)
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: key %q targets a symbolic link", ErrInvalidKey, key)
	}

	if err := root.Remove(relKey); err != nil && !errors.Is(err, os.ErrNotExist) {
		if isRootEscapeErr(err) {
			return fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		return fmt.Errorf("media: delete local object: %w", err)
	}
	if strings.HasPrefix(key, "_staging/") || strings.HasPrefix(key, "quarantine/") {
		pruneEmptyDirsInRoot(root, filepath.Dir(relKey))
	}
	return nil
}

func pruneEmptyDirsInRoot(root *os.Root, relDir string) {
	cur := filepath.Clean(relDir)
	for cur != "." && cur != "" && cur != string(filepath.Separator) {
		if err := root.Remove(cur); err != nil {
			break
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
}

func (l *LocalStorage) CopyObject(ctx context.Context, srcKey, dstKey string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rc, err := l.Get(ctx, srcKey)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	return l.PutStream(ctx, dstKey, rc, -1, "")
}

func (l *LocalStorage) CopyObjectWithMetadata(ctx context.Context, srcKey, dstKey, _, _ string) error {
	return l.CopyObject(ctx, srcKey, dstKey)
}

func (l *LocalStorage) PresignPut(_ context.Context, _ string, _ string, _ int64, _ time.Duration) (*PresignedUpload, error) {
	return nil, ErrPresignNotSupported
}
