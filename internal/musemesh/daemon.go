package musemesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Daemon is the running node: network child process, sentinel loop,
// heartbeat loop, and the loopback API the local Muse process uses.
//
// Loopback API (127.0.0.1 only, no credentials leave the machine):
//
//	GET  /status    node + network + MB reachability, honestly split
//	GET  /peers     forward the MB mesh roster (send-file targets)
//	POST /report    forward a report payload to MuseBridge
//	POST /watch     {dir, task_id} set sentinel target
//	POST /knock     {code} pairing exchange (blocks until MB decides)
//	POST /gateway   {method,path,body} proxy one /api/v1/... call
//	                under this node's identity (see gateway.go)
type Daemon struct {
	home  string
	cfg   Config
	store *IdentityStore
	mb    *MBClient
	net   *NetworkManager
	log   *log.Logger

	mu sync.Mutex
	// identity is atomic, not mu-guarded: the MB/network secret
	// callbacks run under other locks, and locking mu there created
	// an AB-BA order with NetworkManager.mu (independent review).
	identity   atomic.Pointer[Identity]
	mbOK       bool
	mbChecked  time.Time
	mbErr      string
	watchDir   string
	taskID     string
	lastChange time.Time
	changes    int
	truncated  bool
	verified   bool
	verifyErr  string
	knockMu    sync.Mutex
	toolCalls  int64 // gateway proxy calls, sentinel tool-call signal
}

func NewDaemon(home string, cfg Config, logger *log.Logger) (*Daemon, error) {
	if err := EnsureNodeName(home, &cfg); err != nil {
		logger.Printf("musemesh: node_name setup failed: %v", err)
	}
	if err := EnsureShareDir(home, &cfg); err != nil {
		logger.Printf("musemesh: share_dir setup failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	d := &Daemon{
		home: home, cfg: cfg, log: logger,
		store:    NewIdentityStore(home),
		watchDir: cfg.WatchDir, taskID: cfg.TaskID,
	}
	if id, err := d.store.Load(); err == nil {
		d.identity.Store(&id)
	} else {
		d.identity.Store(&Identity{})
		if !errors.Is(err, os.ErrNotExist) {
			logger.Printf("musemesh: identity load failed (treating as not onboarded): %v", err)
		}
	}
	d.mb = NewMBClient(cfg.MBURL, func() string { return d.identity.Load().AccessKey })
	d.net = NewNetworkManager(cfg.Network, func() string { return d.identity.Load().LinkSecret })
	d.net.Home = home
	return d, nil
}

// Identity returns a copy of the loaded identity (callers must not log it).
func (d *Daemon) Identity() Identity { return *d.identity.Load() }

// SaveIdentity persists new credential material and swaps it in.
func (d *Daemon) SaveIdentity(id Identity) error {
	if err := d.store.Save(id); err != nil {
		return err
	}
	d.identity.Store(&id)
	return nil
}

// Status is the /status payload.
func (d *Daemon) Status() map[string]any {
	netStatus := d.net.Status() // before d.mu: lock order is net -> daemon nowhere
	d.mu.Lock()
	defer d.mu.Unlock()
	id := d.identity.Load()
	return map[string]any{
		"node":               d.cfg.NodeName,
		"account_id":         id.AccountID,
		"account_name":       id.AccountName,
		"key_stored":         id.Ready(),
		"link_secret_stored": id.LinkSecret != "",
		"node_key_stored":    id.NodePrivateKey != "",
		"onboarded":          id.Ready() && d.verified,
		"verified":           d.verified,
		"verify_error":       d.verifyErr,
		"mb_url":             d.cfg.MBURL,
		"mb_reachable":       d.mbOK,
		"mb_checked":         d.mbChecked,
		"mb_error":           d.mbErr,
		"network":            netStatus,
		"watch_dir":          d.watchDir,
		"task_id":            d.taskID,
		"last_change":        d.lastChange,
		"changes":            d.changes,
		"watch_truncated":    d.truncated,
	}
}

func (d *Daemon) checkMB(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := d.mb.Health(ctx)
	verified, verifyErr := false, ""
	if err == nil && d.identity.Load().Ready() {
		if verr := d.mb.Verify(ctx); verr != nil {
			verifyErr = verr.Error()
		} else {
			verified = true
		}
	}
	d.mu.Lock()
	d.mbChecked = time.Now()
	d.mbOK = err == nil
	d.verified, d.verifyErr = verified, verifyErr
	if err != nil {
		d.mbErr = err.Error()
	} else {
		d.mbErr = ""
	}
	d.mu.Unlock()
}

// Run starts everything and blocks until ctx ends. Network start
// failure is reported in status, not fatal: the local API must stay up
// so Muse can see and report the honest state.
func (d *Daemon) Run(ctx context.Context) error {
	d.selfCheckAfterUpdate()
	if d.cfg.Network.Enabled {
		// Incomplete assignment (pre-onboard) must not stop the
		// daemon: /status and auto-update have to work so a stuck
		// node can report and update itself. Start() refuses with
		// the honest reason, surfaced in network.last_err/problem.
		if err := d.net.Start(ctx); err != nil {
			d.log.Printf("musemesh: network not started: %v", err)
		}
		defer d.net.Stop()
	}
	d.checkMB(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/status", d.handleStatus)
	mux.HandleFunc("/peers", d.handlePeers)
	mux.HandleFunc("/report", d.handleReport)
	mux.HandleFunc("/watch", d.handleWatch)
	mux.HandleFunc("/knock", d.handleKnock)
	mux.HandleFunc("/send-file", d.handleSendFile)
	mux.HandleFunc("/task", d.handleMeshSubmit("task"))
	mux.HandleFunc("/exec-request", d.handleMeshSubmit("exec"))
	mux.HandleFunc("/inbox", d.handleInbox)
	mux.HandleFunc("/job", d.handleJobStatus)
	mux.HandleFunc("/gateway", d.handleGateway)
	srv := &http.Server{Addr: d.cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go d.sentinelLoop(ctx)
	go d.heartbeatLoop(ctx)
	go d.jobLoop(ctx)
	go d.updateLoop(ctx)
	d.postNodeStatus(ctx) // MB sees the node now, not after first heartbeat
	d.log.Printf("musemesh: node %q listening on %s, mb %s", d.cfg.NodeName, d.cfg.Listen, d.cfg.MBURL)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, d.Status())
}

// handlePeers: GET /peers forwards the MB mesh roster so the
// local Muse can pick a send-file/submit target by name or id.
// An old MB without the endpoint surfaces the human upgrade hint
// from MeshPeers, not a bare 404.
func (d *Daemon) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	peers, err := d.mb.MeshPeers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if peers == nil {
		peers = []MeshPeer{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": peers})
}

// ensureReportProject fills a missing/blank project with
// "<node name> 任务" so MB never shows an unnamed task for
// reports that only carried doing/plan. A caller-supplied
// project is never overwritten.
func ensureReportProject(payload map[string]any, nodeName string) {
	if p, ok := payload["project"].(string); ok && strings.TrimSpace(p) != "" {
		return
	}
	if _, present := payload["project"]; present {
		if _, isStr := payload["project"].(string); !isStr {
			return // non-string: leave for MB to validate
		}
	}
	name := strings.TrimSpace(nodeName)
	if name == "" {
		name = "MuseMesh"
	}
	payload["project"] = name + " 任务"
}

func (d *Daemon) handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var payload map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	ensureReportProject(payload, d.cfg.NodeName)
	out, err := d.mb.Report(r.Context(), payload)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "mb": out})
		return
	}
	if tid, ok := out["task_id"].(string); ok && tid != "" {
		d.mu.Lock()
		d.taskID = tid
		d.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}

func (d *Daemon) handleWatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Dir    string `json:"dir"`
		TaskID string `json:"task_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	d.mu.Lock()
	if req.Dir != "" {
		d.watchDir = req.Dir
	}
	if req.TaskID != "" {
		d.taskID = req.TaskID
	}
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (d *Daemon) handleKnock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || req.Code == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "code required"})
		return
	}
	if !d.knockMu.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "knock already in progress"})
		return
	}
	defer d.knockMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Minute)
	defer cancel()
	res, err := d.mb.KnockWait(ctx, req.Code, d.cfg.NodeName, d.cfg.Device)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if res.Approved {
		id := d.Identity()
		id.Gateway = res.Gateway
		id.NetworkEnabled = res.NetworkEnabled
		id.ApprovedAt = time.Now()
		if err := d.SaveIdentity(id); err != nil {
			d.log.Printf("musemesh: persist knock result failed: %v", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approved": res.Approved, "gateway": res.Gateway,
		"network_enabled": res.NetworkEnabled, "next": res.Next,
	})
}

// sentinelLoop polls the watched directory and reports only real
// changes. Baseline is taken immediately (not after first tick, which
// swallowed early changes) and reset whenever the watched dir changes
// (diffing across directories would report fake changes).
func (d *Daemon) sentinelLoop(ctx context.Context) {
	var prev RichSnapshot
	prevDir := ""
	var prevProc ProcTotals
	var prevTools int64
	poll := func() {
		d.mu.Lock()
		dir, taskID, tools := d.watchDir, d.taskID, d.toolCalls
		d.mu.Unlock()
		if dir == "" {
			prev, prevDir = nil, ""
			return
		}
		snap, truncated := TakeRichSnapshot(dir)
		proc := MeasureChildWork(dir)
		d.mu.Lock()
		d.truncated = truncated
		d.mu.Unlock()
		if prev != nil && dir == prevDir {
			changed, diffLines := EffectiveDiff(prev, snap)
			cpuDelta := proc.CPUMs - prevProc.CPUMs
			if cpuDelta < 0 {
				cpuDelta = 0
			}
			ioDelta := proc.IOBytes - prevProc.IOBytes
			if ioDelta < 0 {
				ioDelta = 0
			}
			toolDelta := int(tools - prevTools)
			if toolDelta < 0 {
				toolDelta = 0
			}
			// Report only measured evidence: effective diff, or
			// real child compute/IO, or tool calls. Silence stays
			// silence so MB can still detect a true stall.
			if len(changed) > 0 || cpuDelta > 0 || ioDelta > 0 || toolDelta > 0 {
				rel := make([]string, 0, len(changed))
				for _, p := range changed {
					if r, err := filepath.Rel(dir, p); err == nil {
						rel = append(rel, r)
					} else {
						rel = append(rel, p)
					}
				}
				d.mu.Lock()
				if len(changed) > 0 {
					d.lastChange = time.Now()
					d.changes += len(changed)
				}
				d.mu.Unlock()
				if taskID != "" {
					detail := SentinelDetail(dir, changed)
					if len(changed) == 0 {
						detail = "本地子进程在干活（CPU/IO 有增量）"
					}
					hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
					if _, err := d.mb.HeartbeatSignals(hctx, taskID, detail, rel, diffLines, cpuDelta, ioDelta, toolDelta); err != nil {
						d.log.Printf("musemesh: sentinel heartbeat failed: %v", err)
					}
					cancel()
				}
			}
		}
		prev, prevDir, prevProc, prevTools = snap, dir, proc, tools
	}
	poll()
	ticker := time.NewTicker(time.Duration(d.cfg.SentinelSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

// heartbeatLoop keeps MB reachability fresh and, when a task is
// active, sends an honest alive tick (files_changed=0, phase "alive":
// liveness only, never counted as progress).
func (d *Daemon) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Duration(d.cfg.HeartbeatSec) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		d.checkMB(ctx)
		// Self-heal the network child if it died.
		if d.cfg.Network.Enabled && !d.net.Status().Running {
			if err := d.net.Start(ctx); err != nil {
				d.log.Printf("musemesh: network restart failed: %v", err)
			}
		}
		d.postNodeStatus(ctx)
		d.mu.Lock()
		taskID := d.taskID
		d.mu.Unlock()
		if taskID != "" {
			hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			if _, err := d.mb.Heartbeat(hctx, taskID, "alive", fmt.Sprintf("节点 %s 在线", d.cfg.NodeName), 0); err != nil {
				d.log.Printf("musemesh: heartbeat failed: %v", err)
			}
			cancel()
		}
	}
}

// postNodeStatus reports registry status to MB when a key is stored.
// name carries the node name: MB's registry takes the node name from
// here, and without it the registry name stays equal to the account
// name, so send-file addressed by node name 404s on a real machine.
func (d *Daemon) postNodeStatus(ctx context.Context) {
	if !d.identity.Load().Ready() {
		return
	}
	d.mu.Lock()
	taskID, watchDir, lastChange, changes := d.taskID, d.watchDir, d.lastChange, d.changes
	d.mu.Unlock()
	nctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	err := d.mb.NodeStatus(nctx, map[string]any{
		"name": d.cfg.NodeName, "version": Version, "virtual_ip": d.cfg.Network.VirtualIP,
		"network_up": d.net.Status().Running, "watch_dir": watchDir,
		"task_id": taskID, "last_change": lastChange, "changes": changes,
	})
	if err != nil {
		d.log.Printf("musemesh: node status post failed: %v", err)
	}
}

// handleSendFile: POST /send-file {to, path} uploads a local file to a
// peer node through the MB relay spool.
func (d *Daemon) handleSendFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		To   string `json:"to"`
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || req.To == "" || req.Path == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "to and path required"})
		return
	}
	// Sending is jailed to share_dir too: the loopback API must not
	// become a read-any-file exfiltration path for local processes.
	rel := req.Path
	if filepath.IsAbs(rel) {
		r, rerr := filepath.Rel(d.cfg.ShareDir, rel)
		if rerr != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "send-file path must be inside share_dir"})
			return
		}
		rel = r
	}
	jailed, err := jailPath(d.cfg.ShareDir, rel)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "send-file path must be inside share_dir: " + err.Error()})
		return
	}
	out, err := d.mb.SendMeshFile(r.Context(), req.To, jailed)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "mb": out})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleMeshSubmit forwards task/exec requests to MB, which enforces
// switches, approval and audit. The node never decides peer policy.
func (d *Daemon) handleMeshSubmit(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req map[string]any
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		req["kind"] = kind
		out, err := d.mb.SubmitMeshJob(r.Context(), req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "mb": out})
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// handleInbox: GET /inbox lists task descriptions delivered to this node.
func (d *Daemon) handleInbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	tasks, err := d.InboxTasks()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

// handleJobStatus: GET /job?id=mesh_... polls a sent/received job.
func (d *Daemon) handleJobStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Query().Get("id") == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "GET /job?id= required"})
		return
	}
	out, err := d.mb.MeshJobStatus(r.Context(), r.URL.Query().Get("id"))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "mb": out})
		return
	}
	writeJSON(w, http.StatusOK, out)
}
