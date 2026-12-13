package musemesh

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Sentinel logic ported from scripts/mb-sentinel.py: snapshot file
// mtimes under the watched project, diff between polls, report only
// real changes. No change = no report, so a genuinely stuck agent is
// still detected by MuseBridge instead of fake-green heartbeats.

var excludeDirs = map[string]bool{
	".git": true, "node_modules": true, "dist": true, "build": true,
	"target": true, "__pycache__": true, ".next": true, "coverage": true,
	".venv": true, "venv": true, ".cache": true, "tmp": true,
	".idea": true, ".vscode": true,
}

var excludeSuffixes = []string{".tsbuildinfo", ".pyc", ".log", ".tmp", ".swp"}

const maxSnapshotFiles = 20000

// Snapshot maps file path -> mtime (unix nano) under root.
type Snapshot map[string]int64

// TakeSnapshot returns the snapshot and whether it hit the file cap
// (changes beyond the cap are missed; callers surface that in
// /status instead of pretending full coverage).
func TakeSnapshot(root string) (Snapshot, bool) {
	truncated := false
	out := Snapshot{}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && excludeDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		for _, suf := range excludeSuffixes {
			if strings.HasSuffix(d.Name(), suf) {
				return nil
			}
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		out[path] = info.ModTime().UnixNano()
		if len(out) >= maxSnapshotFiles {
			truncated = true
			return filepath.SkipAll
		}
		return nil
	})
	return out, truncated
}

// Diff returns paths added, modified, or deleted between snapshots.
func Diff(old, new Snapshot) []string {
	var changed []string
	for p, m := range new {
		if old[p] != m {
			changed = append(changed, p)
		}
	}
	for p := range old {
		if _, ok := new[p]; !ok {
			changed = append(changed, p)
		}
	}
	return changed
}

// SentinelDetail renders the human detail line MB shows, e.g.
// "本地改了 3 个文件，最后改动 21:47:03 internal/x.go".
func SentinelDetail(root string, changed []string) string {
	detail := "本地改了 " + strconv.Itoa(len(changed)) + " 个文件"
	var latest string
	var latestTime time.Time
	for _, p := range changed {
		if info, err := os.Stat(p); err == nil && info.ModTime().After(latestTime) {
			latest, latestTime = p, info.ModTime()
		}
	}
	if latest != "" {
		rel, err := filepath.Rel(root, latest)
		if err != nil {
			rel = latest
		}
		detail += "，最后改动 " + latestTime.Format("15:04:05") + " " + rel
	}
	return detail
}
