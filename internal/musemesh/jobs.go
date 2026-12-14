package musemesh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/ASTACLE/MuseMesh/internal/procwin"
	"time"
)

// MeshJob mirrors the gateway job shape (internal/gateway/mesh.go).
type MeshJob struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	FromID   string `json:"from_id"`
	FromName string `json:"from_name"`
	ToID     string `json:"to_id"`
	ToName   string `json:"to_name"`
	Status   string `json:"status"`
	Path     string `json:"path,omitempty"`
	Content  string `json:"content,omitempty"`
	Command  string `json:"command,omitempty"`
	Title    string `json:"title,omitempty"`
	Body     string `json:"body,omitempty"`
	FileName string `json:"file_name,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Result   string `json:"result,omitempty"`
	Error    string `json:"error,omitempty"`
}

// jailPath resolves rel inside root and refuses anything escaping it
// (.., absolute paths, symlink hops out of the root).
func jailPath(root, rel string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", fmt.Errorf("share_dir not configured on this node")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = real
	}
	clean := filepath.Clean("/" + strings.ReplaceAll(rel, "\\", "/"))
	target := filepath.Join(absRoot, clean)
	// Walk up to the deepest existing ancestor and check its real path
	// stays inside, so a symlinked dir cannot smuggle writes out.
	probe := target
	for {
		if real, err := filepath.EvalSymlinks(probe); err == nil {
			if real != absRoot && !strings.HasPrefix(real, absRoot+string(filepath.Separator)) {
				return "", fmt.Errorf("path escapes share_dir")
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	if target != absRoot && !strings.HasPrefix(target, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes share_dir")
	}
	return target, nil
}

type folderEntry struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
	Mod  string `json:"mod"`
}

// executeJob runs one claimed job locally. Folder and file work is
// jailed to cfg.ShareDir; exec runs only jobs MB already approved
// (claim never returns pending-approval jobs) with a hard timeout.
func (d *Daemon) executeJob(ctx context.Context, job MeshJob) (string, error) {
	switch job.Kind {
	case "folder_list":
		target, err := jailPath(d.cfg.ShareDir, job.Path)
		if err != nil {
			return "", err
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			return "", err
		}
		out := []folderEntry{}
		for _, e := range entries {
			info, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, folderEntry{Name: e.Name(), Dir: e.IsDir(), Size: info.Size(), Mod: info.ModTime().Format(time.RFC3339)})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		data, _ := json.Marshal(map[string]any{"path": job.Path, "entries": out})
		return string(data), nil
	case "folder_read":
		target, err := jailPath(d.cfg.ShareDir, job.Path)
		if err != nil {
			return "", err
		}
		f, err := os.Open(target)
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		data, err := io.ReadAll(io.LimitReader(f, 512<<10))
		if err != nil {
			return "", err
		}
		out, _ := json.Marshal(map[string]any{"path": job.Path, "content": string(data), "truncated": len(data) == 512<<10})
		return string(out), nil
	case "folder_write":
		target, err := jailPath(d.cfg.ShareDir, job.Path)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(target, []byte(job.Content), 0o600); err != nil {
			return "", err
		}
		return fmt.Sprintf("wrote %d bytes to %s", len(job.Content), job.Path), nil
	case "folder_delete":
		target, err := jailPath(d.cfg.ShareDir, job.Path)
		if err != nil {
			return "", err
		}
		// Compare against the REAL root: share_dir may be a symlink
		// or relative path, where Clean(ShareDir) never equals the
		// resolved target and the root itself could be deleted.
		realRoot, _ := filepath.Abs(d.cfg.ShareDir)
		if real, err := filepath.EvalSymlinks(realRoot); err == nil {
			realRoot = real
		}
		if target == realRoot {
			return "", fmt.Errorf("refusing to delete the share root itself")
		}
		if err := os.RemoveAll(target); err != nil {
			return "", err
		}
		return "deleted " + job.Path, nil
	case "file":
		return d.receiveFile(ctx, job)
	case "task":
		return d.storeTask(job)
	case "exec":
		return runExecJob(ctx, job, d.cfg.ShareDir)
	default:
		return "", fmt.Errorf("unknown job kind %q", job.Kind)
	}
}

// receiveFile downloads the spooled file from MB, verifies SHA256 and
// lands it in share_dir/inbox without ever overwriting an existing file.
func (d *Daemon) receiveFile(ctx context.Context, job MeshJob) (string, error) {
	if strings.TrimSpace(d.cfg.ShareDir) == "" {
		return "", fmt.Errorf("share_dir not configured on this node")
	}
	inbox, err := jailPath(d.cfg.ShareDir, "inbox")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		return "", err
	}
	// Re-jail after creation: a pre-planted inbox symlink must not
	// redirect received files outside share_dir.
	if inbox, err = jailPath(d.cfg.ShareDir, "inbox"); err != nil {
		return "", err
	}
	body, err := d.mb.DownloadMeshFile(ctx, job.ID)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	tmp, err := os.CreateTemp(inbox, ".incoming-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, h), body)
	_ = tmp.Close()
	if err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(job.SHA256) {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("sha256 mismatch on received file, discarded")
	}
	name := filepath.Base(job.FileName)
	dest := filepath.Join(inbox, name)
	for i := 1; ; i++ {
		if _, err := os.Stat(dest); os.IsNotExist(err) {
			break
		}
		ext := filepath.Ext(name)
		dest = filepath.Join(inbox, fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, ext), i, ext))
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return fmt.Sprintf("received %s (%d bytes) from %s into inbox/%s", name, size, job.FromName, filepath.Base(dest)), nil
}

// storeTask drops a task description into the local inbox; the Muse
// process reads it via GET /inbox and decides what to do. This is the
// default cross-node channel (no remote execution involved).
func (d *Daemon) storeTask(job MeshJob) (string, error) {
	dir := filepath.Join(d.home, "inbox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	data, _ := json.MarshalIndent(map[string]any{
		"id": job.ID, "from": job.FromName, "title": job.Title,
		"body": job.Body, "received_at": time.Now().Format(time.RFC3339),
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, job.ID+".json"), data, 0o600); err != nil {
		return "", err
	}
	return "task delivered to inbox: " + job.Title, nil
}

// InboxTasks lists delivered task descriptions, newest first.
func (d *Daemon) InboxTasks() ([]map[string]any, error) {
	dir := filepath.Join(d.home, "inbox")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var task map[string]any
		if json.Unmarshal(data, &task) == nil {
			out = append(out, task)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return fmt.Sprint(out[i]["received_at"]) > fmt.Sprint(out[j]["received_at"])
	})
	return out, nil
}

const execJobTimeout = 120 * time.Second
const execOutputCap = 64 << 10

// runExecJob executes an MB-approved command. Approval happened on the
// hub (user click or whitelist); the node still enforces timeout and
// output caps, and runs in share_dir when configured.
func runExecJob(ctx context.Context, job MeshJob, shareDir string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, execJobTimeout)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/c", job.Command)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", job.Command)
	}
	if shareDir != "" {
		if info, err := os.Stat(shareDir); err == nil && info.IsDir() {
			cmd.Dir = shareDir
		}
	}
	procwin.Hide(cmd) // no console flash on Windows desktops
	out, err := cmd.CombinedOutput()
	text := string(out)
	if len(text) > execOutputCap {
		text = text[:execOutputCap] + "\n[output truncated]"
	}
	if ctx.Err() == context.DeadlineExceeded {
		return text, fmt.Errorf("command timed out after %s", execJobTimeout)
	}
	if err != nil {
		return text, fmt.Errorf("exit: %w", err)
	}
	return text, nil
}

// failureLogGate rate-limits repeated failure logging: the first
// failure of an outage logs immediately, repeats inside the interval
// are only counted, the next log after the interval carries the
// suppressed count, and recovery is reported once. Without it, a
// 3-second poll against an offline MB wrote a log line forever
// (main node, 2026-12-14).
type failureLogGate struct {
	interval   time.Duration
	failing    bool
	lastLogged time.Time
	suppressed int
}

func (g *failureLogGate) failure(now time.Time) (log bool, suppressed int) {
	if !g.failing {
		g.failing = true
		g.lastLogged = now
		g.suppressed = 0
		return true, 0
	}
	if now.Sub(g.lastLogged) >= g.interval {
		suppressed = g.suppressed
		g.suppressed = 0
		g.lastLogged = now
		return true, suppressed
	}
	g.suppressed++
	return false, 0
}

func (g *failureLogGate) success() (recovered bool, suppressed int) {
	if !g.failing {
		return false, 0
	}
	g.failing = false
	suppressed = g.suppressed
	g.suppressed = 0
	return true, suppressed
}

// claimPollWait is the delay before the next claim poll given the
// count of consecutive failures: 3s normally, doubling while MB is
// unreachable, capped at 30s so recovery is still noticed promptly.
// Backing off matters beyond our own log: every failed claim makes
// easytier-core log a port-forward ERROR of its own.
func claimPollWait(consecutiveFailures int) time.Duration {
	wait := 3 * time.Second
	for i := 0; i < consecutiveFailures && wait < 30*time.Second; i++ {
		wait *= 2
	}
	if wait > 30*time.Second {
		wait = 30 * time.Second
	}
	return wait
}

// jobLoop polls MB for claimable jobs and executes them one at a time.
func (d *Daemon) jobLoop(ctx context.Context) {
	claimLog := &failureLogGate{interval: 5 * time.Minute}
	failures := 0
	for {
		if d.identity.Load().Ready() {
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			jobs, err := d.mb.ClaimJobs(cctx)
			cancel()
			if err != nil {
				failures++
				if log, suppressed := claimLog.failure(time.Now()); log {
					if suppressed > 0 {
						d.log.Printf("musemesh: job claim still failing (%d repeats suppressed): %v", suppressed, err)
					} else {
						d.log.Printf("musemesh: job claim failed: %v", err)
					}
				}
			} else {
				failures = 0
				if recovered, suppressed := claimLog.success(); recovered {
					d.log.Printf("musemesh: job claim recovered (%d repeats suppressed)", suppressed)
				}
			}
			for _, job := range jobs {
				result, jerr := d.executeJob(ctx, job)
				rctx, rcancel := context.WithTimeout(ctx, 20*time.Second)
				errText := ""
				if jerr != nil {
					errText = jerr.Error()
				}
				if err := d.mb.JobResult(rctx, job.ID, jerr == nil, result, errText); err != nil {
					d.log.Printf("musemesh: job result post failed (%s): %v", job.ID, err)
				}
				rcancel()
			}
		}
		timer := time.NewTimer(claimPollWait(failures))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
