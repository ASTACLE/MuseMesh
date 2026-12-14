package musemesh

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// signals.go: multi-source liveness measured by the node sentinel
// (2026-12-14 item 1). The sentinel is embedded in this binary —
// the standalone mb_sentinel.py script is retired; there is one
// sentinel and it lives here.
//
// What the node can really measure, and reports:
//   - effective file changes: content-aware. A file whose only
//     change is blank/comment lines, or temp/log/cache churn, is
//     NOT an effective change (anti fake-life by touching junk).
//   - child-process CPU/IO: on Linux, processes whose cwd is inside
//     the watched directory, summed from /proc/<pid>/stat + io.
//   - tool-call increments: gateway proxy calls through this node.
// What it cannot measure per-process (network bytes: /proc only
// exposes global counters) is reported as absent, never invented.

// FileSig is the content-aware signature of one watched file.
type FileSig struct {
	Mtime     int64
	Size      int64
	CodeHash  string // hash of non-blank, non-comment lines (text files)
	CodeLines int
}

// RichSnapshot maps path -> FileSig.
type RichSnapshot map[string]FileSig

const maxHashBytes = 256 << 10

var commentPrefixes = []string{"//", "#", "--", "/*", "*", "<!--", ";"}

func codeSignature(data []byte) (string, int) {
	h := sha256.New()
	lines := 0
	for _, line := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		comment := false
		for _, p := range commentPrefixes {
			if strings.HasPrefix(t, p) {
				comment = true
				break
			}
		}
		if comment {
			continue
		}
		h.Write([]byte(t))
		h.Write([]byte{0})
		lines++
	}
	return hex.EncodeToString(h.Sum(nil)), lines
}

// TakeRichSnapshot snapshots with content signatures for small
// files; large/binary files fall back to size+mtime.
func TakeRichSnapshot(root string) (RichSnapshot, bool) {
	base, truncated := TakeSnapshot(root)
	out := RichSnapshot{}
	for path, mtime := range base {
		sig := FileSig{Mtime: mtime}
		if info, err := os.Stat(path); err == nil {
			sig.Size = info.Size()
			if info.Size() <= maxHashBytes {
				if data, err := os.ReadFile(path); err == nil && isText(data) {
					sig.CodeHash, sig.CodeLines = codeSignature(data)
				}
			}
		}
		out[path] = sig
	}
	return out, truncated
}

func isText(data []byte) bool {
	for _, b := range data {
		if b == 0 {
			return false
		}
	}
	return true
}

// EffectiveDiff returns paths whose REAL content changed (code hash
// or size for binary/large) plus the approximate changed code-line
// count. Blank/comment-only edits and mtime touches do not count.
func EffectiveDiff(old, new RichSnapshot) (paths []string, diffLines int) {
	for p, sig := range new {
		prev, existed := old[p]
		if !existed {
			paths = append(paths, p)
			diffLines += maxInt(sig.CodeLines, 1)
			continue
		}
		if sig.CodeHash != "" && prev.CodeHash != "" {
			if sig.CodeHash != prev.CodeHash {
				paths = append(paths, p)
				d := sig.CodeLines - prev.CodeLines
				if d < 0 {
					d = -d
				}
				diffLines += maxInt(d, 1)
			}
			continue
		}
		if sig.Size != prev.Size {
			paths = append(paths, p)
			diffLines++
		}
	}
	for p, sig := range old {
		if _, ok := new[p]; !ok {
			paths = append(paths, p)
			diffLines += maxInt(sig.CodeLines, 1)
		}
	}
	return paths, diffLines
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ProcTotals is summed CPU/IO of processes working in a directory.
type ProcTotals struct {
	CPUMs   int64
	IOBytes int64
	Procs   int
}

// MeasureChildWork sums CPU time and IO bytes of processes whose
// cwd is inside dir (Linux /proc; other platforms return zero —
// the caller reports absence, not a fabricated number).
func MeasureChildWork(dir string) ProcTotals {
	var tot ProcTotals
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return tot
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return tot
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		cwd, err := os.Readlink(filepath.Join("/proc", e.Name(), "cwd"))
		if err != nil {
			continue
		}
		if cwd != absDir && !strings.HasPrefix(cwd, absDir+string(filepath.Separator)) {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// utime/stime are fields 14/15; comm may contain spaces, so
		// parse after the last ')'.
		s := string(stat)
		if i := strings.LastIndex(s, ")"); i >= 0 {
			fields := strings.Fields(s[i+1:])
			if len(fields) > 12 {
				utime, _ := strconv.ParseInt(fields[11], 10, 64)
				stime, _ := strconv.ParseInt(fields[12], 10, 64)
				tot.CPUMs += (utime + stime) * 10 // USER_HZ=100 on Linux
			}
		}
		if ioData, err := os.ReadFile(filepath.Join("/proc", e.Name(), "io")); err == nil {
			for _, line := range strings.Split(string(ioData), "\n") {
				if strings.HasPrefix(line, "read_bytes:") || strings.HasPrefix(line, "write_bytes:") {
					n, _ := strconv.ParseInt(strings.TrimSpace(strings.SplitN(line, ":", 2)[1]), 10, 64)
					tot.IOBytes += n
				}
			}
		}
		tot.Procs++
	}
	return tot
}
