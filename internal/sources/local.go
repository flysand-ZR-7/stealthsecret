// Package sources produces scannable engine.Target streams from local paths,
// full git history, staged git changes, GitHub repositories via API, authorized
// JS URLs, and Burp Suite XML exports.
package sources

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
)

// IgnoreFunc reports whether a relative path should be skipped before scanning.
type IgnoreFunc func(path string) bool

// WalkLocal streams all regular files under root (or a single file) into out.
// It always skips .git metadata directories and respects ctx cancellation.
func WalkLocal(ctx context.Context, root string, ignore IgnoreFunc, out chan<- engine.Target) error {
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if ignore != nil && ignore(root) {
			return nil
		}
		return emitFile(ctx, root, root, out)
	}

	return filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // keep scanning other files on permission errors
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			rel, err := filepath.Rel(root, path)
			if err == nil && rel != "." && ignore != nil && ignore(filepath.ToSlash(rel)+"/") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)
		if ignore != nil && ignore(relSlash) {
			return nil
		}
		return emitFile(ctx, path, relSlash, out)
	})
}

func emitFile(ctx context.Context, fullPath, displayPath string, out chan<- engine.Target) error {
	// Stream large files instead of loading them entirely into RAM; read small
	// files directly so we never leak open file descriptors in buffered channels.
	info, err := os.Stat(fullPath)
	if err != nil || info.Size() == 0 {
		return nil
	}
	if info.Size() <= 4*1024*1024 {
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return nil
		}
		select {
		case out <- engine.Target{Path: displayPath, Data: data}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// For files > 4 MB, stream in a wrapper that closes on EOF or cancel.
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	rc := &autoCloseReader{f: f}
	select {
	case out <- engine.Target{Path: displayPath, Reader: rc}:
		return nil
	case <-ctx.Done():
		_ = f.Close()
		return ctx.Err()
	}
}

type autoCloseReader struct {
	f      *os.File
	closed bool
}

func (a *autoCloseReader) Read(p []byte) (int, error) {
	n, err := a.f.Read(p)
	if err != nil && !a.closed {
		a.closed = true
		_ = a.f.Close()
	}
	return n, err
}
