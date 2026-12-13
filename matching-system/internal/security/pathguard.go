package security

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

const MaxAvatarBytes = 2 * 1024 * 1024 // 2 MiB

var (
	ErrPathTraversal    = errors.New("path traversal or invalid filename rejected")
	ErrUnsupportedMedia = errors.New("unsupported or disallowed file content type")
	ErrFileTooLarge     = errors.New("uploaded file exceeds maximum size")

	safeAvatarFilenameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\.(png|jpg|jpeg|webp)$`)
)

// SafeStorage provides Path-Traversal-hardened file storage backed by Go's os.Root
// (OS-level directory containment preventing .. escapes and symlink traversal).
type SafeStorage struct {
	baseAbs string
	root    *os.Root
}

// NewSafeStorage initializes baseDir and opens an os.Root handle confined to that directory.
func NewSafeStorage(baseDir string) (*SafeStorage, error) {
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve storage base dir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, fmt.Errorf("create storage base dir: %w", err)
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("open os.Root: %w", err)
	}
	return &SafeStorage{
		baseAbs: abs,
		root:    root,
	}, nil
}

// Close closes the underlying os.Root handle.
func (s *SafeStorage) Close() error {
	if s.root != nil {
		return s.root.Close()
	}
	return nil
}

// ValidateFilename enforces strict path-traversal defenses before any filesystem operation.
func ValidateFilename(rawName string) (string, error) {
	if rawName == "" || len(rawName) > 128 {
		return "", ErrPathTraversal
	}
	// Reject null bytes, URL-encoded traversal attempts, or raw separators immediately.
	if strings.ContainsRune(rawName, '\x00') ||
		strings.Contains(rawName, "/") ||
		strings.Contains(rawName, `\`) ||
		strings.Contains(rawName, "..") ||
		strings.Contains(rawName, "%") {
		return "", ErrPathTraversal
	}
	if decoded, err := url.PathUnescape(rawName); err == nil && decoded != rawName {
		return "", ErrPathTraversal
	}

	cleaned := filepath.Clean(rawName)
	if cleaned != rawName || filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, ".") {
		return "", ErrPathTraversal
	}
	if !safeAvatarFilenameRe.MatchString(cleaned) {
		return "", ErrPathTraversal
	}
	return cleaned, nil
}

// SaveAvatar validates content magic bytes, generates an opaque UUID filename (ignoring
// any user-supplied path/filename), and writes safely inside os.Root.
func (s *SafeStorage) SaveAvatar(data []byte) (string, string, error) {
	if len(data) == 0 {
		return "", "", ErrUnsupportedMedia
	}
	if len(data) > MaxAvatarBytes {
		return "", "", ErrFileTooLarge
	}

	mimeType := http.DetectContentType(data)
	var ext string
	switch mimeType {
	case "image/png":
		ext = "png"
	case "image/jpeg":
		ext = "jpg"
	case "image/webp":
		ext = "webp"
	default:
		return "", "", ErrUnsupportedMedia
	}

	key := uuid.NewString() + "." + ext
	// Double-check containment relative to baseAbs
	joined := filepath.Join(s.baseAbs, key)
	rel, err := filepath.Rel(s.baseAbs, joined)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", "", ErrPathTraversal
	}

	f, err := s.root.OpenFile(key, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	if _, err := f.Write(data); err != nil {
		return "", "", err
	}
	return key, mimeType, nil
}

// OpenAvatar safely validates filename and reads the file strictly within os.Root.
func (s *SafeStorage) OpenAvatar(rawFilename string) ([]byte, string, error) {
	safeName, err := ValidateFilename(rawFilename)
	if err != nil {
		return nil, "", err
	}

	// Defense-in-depth canonicalization check
	joined := filepath.Join(s.baseAbs, safeName)
	rel, err := filepath.Rel(s.baseAbs, joined)
	if err != nil || rel != safeName || strings.HasPrefix(rel, "..") {
		return nil, "", ErrPathTraversal
	}

	f, err := s.root.Open(safeName)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxAvatarBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > MaxAvatarBytes {
		return nil, "", ErrFileTooLarge
	}
	return data, http.DetectContentType(data), nil
}
