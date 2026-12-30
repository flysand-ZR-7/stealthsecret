package sources

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
)

const commitMarker = "STEALTHSECRET_COMMIT:"

// ScanGitHistory streams full git commit history across all branches, tags,
// and deleted files (`git log -p --all`) into engine.Target hunks with accurate
// file paths, commit hashes, author names, author dates, and line numbers.
func ScanGitHistory(ctx context.Context, repoDir string, ignore IgnoreFunc, out chan<- engine.Target) error {
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir,
		"log", "-p", "--all", "--no-color", "--unified=0",
		"--format=format:"+commitMarker+"%H\x1f%an\x1f%aI",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git log stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git log: %w", err)
	}

	parseErr := parseGitDiffStream(ctx, stdout, false, ignore, out)
	waitErr := cmd.Wait()
	if parseErr != nil {
		return parseErr
	}
	if waitErr != nil {
		// Empty repo with no commits yet is not a crash.
		if strings.Contains(stderr.String(), "does not have any commits yet") {
			return nil
		}
		return fmt.Errorf("git log failed: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ScanGitStaged streams currently staged git changes (`git diff --cached`) for
// pre-commit secret scanning.
func ScanGitStaged(ctx context.Context, repoDir string, ignore IgnoreFunc, out chan<- engine.Target) error {
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir,
		"diff", "--cached", "--no-color", "--unified=0",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("git diff --cached pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git diff --cached: %w", err)
	}

	parseErr := parseGitDiffStream(ctx, stdout, true, ignore, out)
	waitErr := cmd.Wait()
	if parseErr != nil {
		return parseErr
	}
	if waitErr != nil {
		return fmt.Errorf("git diff --cached failed: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// parseGitDiffStream extracts changed lines from `git log -p` or `git diff --cached`
// while preserving real file line numbers (padding blank lines up to the first
// hunk line or emitting per-hunk targets so line numbers stay exact).
func parseGitDiffStream(ctx context.Context, r io.Reader, staged bool, ignore IgnoreFunc, out chan<- engine.Target) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)

	var (
		commit     string
		author     string
		authorDate string
		oldFile    string
		newFile    string
		curFile    string
		inHunk     bool
		hunkBuf    bytes.Buffer
		hunkStart  int
		hunkLine   int
	)
	if staged {
		commit = "staged"
	}

	flushHunk := func() error {
		if hunkBuf.Len() == 0 || curFile == "" {
			hunkBuf.Reset()
			return nil
		}
		if ignore != nil && ignore(curFile) {
			hunkBuf.Reset()
			return nil
		}
		// Prepend (hunkStart - 1) newlines so engine.ScanBytes reports the exact
		// original file line number for every match in the hunk!
		var payload bytes.Buffer
		if hunkStart > 1 && hunkStart < 200000 {
			payload.Grow(hunkStart - 1 + hunkBuf.Len())
			for i := 1; i < hunkStart; i++ {
				payload.WriteByte('\n')
			}
		}
		payload.Write(hunkBuf.Bytes())
		hunkBuf.Reset()

		t := engine.Target{
			Path:       curFile,
			Commit:     commit,
			Author:     author,
			AuthorDate: authorDate,
			Data:       payload.Bytes(),
		}
		select {
		case out <- t:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := sc.Text()

		if strings.HasPrefix(line, commitMarker) {
			if err := flushHunk(); err != nil {
				return err
			}
			meta := strings.Split(strings.TrimPrefix(line, commitMarker), "\x1f")
			if len(meta) >= 3 {
				commit, author, authorDate = meta[0], meta[1], meta[2]
			}
			oldFile, newFile, curFile = "", "", ""
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "diff --git ") {
			if err := flushHunk(); err != nil {
				return err
			}
			oldFile, newFile, curFile = "", "", ""
			inHunk = false
			continue
		}

		if strings.HasPrefix(line, "--- ") {
			p := strings.TrimPrefix(line, "--- ")
			if p != "/dev/null" {
				oldFile = strings.TrimPrefix(p, "a/")
			}
			continue
		}
		if strings.HasPrefix(line, "+++ ") {
			p := strings.TrimPrefix(line, "+++ ")
			if p != "/dev/null" {
				newFile = strings.TrimPrefix(p, "b/")
				curFile = newFile
			} else {
				// Deleted file: preserve its original path!
				curFile = oldFile
			}
			continue
		}

		if strings.HasPrefix(line, "@@ ") {
			if err := flushHunk(); err != nil {
				return err
			}
			startNew, startOld := parseHunkHeader(line)
			if staged || newFile != "" {
				hunkStart = startNew
			} else {
				hunkStart = startOld
			}
			if hunkStart < 1 {
				hunkStart = 1
			}
			hunkLine = hunkStart
			inHunk = true
			continue
		}

		if !inHunk {
			continue
		}

		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			hunkBuf.WriteString(line[1:])
			hunkBuf.WriteByte('\n')
			hunkLine++
		} else if !staged && strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			// In full history scans, also scan removed lines (e.g. deleted files or
			// removed secrets) when newFile is absent or to catch one-commit leaks.
			if newFile == "" {
				hunkBuf.WriteString(line[1:])
				hunkBuf.WriteByte('\n')
				hunkLine++
			}
		} else if strings.HasPrefix(line, " ") {
			hunkBuf.WriteString(line[1:])
			hunkBuf.WriteByte('\n')
			hunkLine++
		}
		_ = hunkLine
	}

	if err := flushHunk(); err != nil {
		return err
	}
	return sc.Err()
}

func parseHunkHeader(line string) (newStart, oldStart int) {
	// Format: @@ -12,4 +34,8 @@ optional context
	fields := strings.Fields(line)
	for _, f := range fields {
		if strings.HasPrefix(f, "-") && len(f) > 1 {
			num := strings.SplitN(f[1:], ",", 2)[0]
			if v, err := strconv.Atoi(num); err == nil {
				oldStart = v
			}
		}
		if strings.HasPrefix(f, "+") && len(f) > 1 {
			num := strings.SplitN(f[1:], ",", 2)[0]
			if v, err := strconv.Atoi(num); err == nil {
				newStart = v
			}
		}
	}
	return newStart, oldStart
}
