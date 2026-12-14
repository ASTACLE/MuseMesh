package musemesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// MBClient talks to the MuseBridge gateway API. Endpoint shapes mirror
// internal/gateway in this repository:
//
//	GET  /api/v1/health            -> {ok, version}
//	POST /api/v1/pairing/exchange  {code,name,avatar,device} blocks
//	                               until the user approves/rejects in
//	                               MB (110s server timeout, 408 = retry
//	                               with same code); returns NO
//	                               credential by design.
//	POST /api/v1/report            Bearer auth; plan/narrative report,
//	                               returns task_id when starting.
//	POST /api/v1/heartbeat         Bearer auth; {task_id, phase,
//	                               detail, files_changed}
type MBClient struct {
	BaseURL string
	Token   func() string // current access key; may return "" pre-onboard
	HTTP    *http.Client

	// 429 backoff knobs; zero values mean defaults (3 retries,
	// real sleep). Tests inject retrySleep to observe waits.
	maxRetries int
	retrySleep func(ctx context.Context, d time.Duration) error
}

func NewMBClient(baseURL string, token func() string) *MBClient {
	return &MBClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

// APIError is a non-2xx MuseBridge response. Code is the stable
// machine-readable field; branch on it, never on Message.
type APIError struct {
	Status  int
	Code    string
	Message string
	// RetryAfter is the server's Retry-After hint on a 429 (0 = none).
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("musebridge http %d (%s): %s", e.Status, e.Code, e.Message)
}

// 429 backoff (docs/protocol.md 文件中继限流): MB rejects over-limit
// requests before processing them, so a 429 is never a half-applied
// operation — retrying the identical request cannot duplicate work.
// Retryable calls therefore wait out Retry-After (RFC 9110: delay
// seconds or HTTP-date) and retry, bounded. Knock is the one
// non-retryable call: it blocks on human approval and has its own
// 408 retry loop in KnockWait.
const (
	defaultMaxRetries = 3
	maxRetryWait      = 120 * time.Second
)

func (c *MBClient) retryLimit() int {
	if c.maxRetries > 0 {
		return c.maxRetries
	}
	return defaultMaxRetries
}

func (c *MBClient) sleep(ctx context.Context, d time.Duration) error {
	if c.retrySleep != nil {
		return c.retrySleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// parseRetryAfter reads a Retry-After header value (delay-seconds or
// HTTP-date). ok=false means absent/unparseable: caller falls back
// to exponential backoff.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		// Cap before converting: a huge hint (buggy/hostile server)
		// would overflow time.Duration and wrap negative, turning
		// the backoff into an immediate retry. retryWait applies
		// the tighter operational cap on top of this.
		if secs > 30*24*3600 {
			secs = 30 * 24 * 3600
		}
		return time.Duration(secs) * time.Second, true
	}
	if when, err := http.ParseTime(v); err == nil {
		if d := when.Sub(now); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// retryWait is how long to wait before retry attempt n (0-based):
// the server's Retry-After when given, else 1s/2s/4s exponential.
// Either way capped, so a hostile or buggy hint cannot park the
// node forever; ctx cancellation still interrupts the wait.
func retryWait(attempt int, header string) time.Duration {
	if d, ok := parseRetryAfter(header, time.Now()); ok {
		if d > maxRetryWait {
			return maxRetryWait
		}
		return d
	}
	d := time.Second << attempt
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

// do performs one JSON API call and decodes the object response.
// retryable=true opts into 429 backoff (see above); the request
// body is re-sent byte-identical.
func (c *MBClient) do(ctx context.Context, method, path string, body any, auth, retryable bool) (map[string]any, error) {
	data, err := c.doBytes(ctx, method, path, body, auth, retryable)
	if err != nil {
		// Preserve the historical contract: a non-2xx response
		// returns its decoded body alongside the APIError.
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out, err
	}
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out, nil
}

// doBytes is do without the object assumption: endpoints whose
// success body is not a JSON object (or whose envelope is still
// settling, e.g. mesh peers) decode the raw bytes themselves.
func (c *MBClient) doBytes(ctx context.Context, method, path string, body any, auth, retryable bool) ([]byte, error) {
	var payload []byte
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		payload = data
	}
	tok := ""
	if auth {
		if c.Token != nil {
			tok = c.Token()
		}
		if tok == "" {
			return nil, fmt.Errorf("no access key stored yet: finish onboarding first")
		}
	}
	for attempt := 0; ; attempt++ {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
		if err != nil {
			return nil, err
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusTooManyRequests && retryable && attempt < c.retryLimit() {
			if err := c.sleep(ctx, retryWait(attempt, resp.Header.Get("Retry-After"))); err != nil {
				return nil, err
			}
			continue
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg, _ := out["error"].(string)
			code, _ := out["code"].(string)
			if msg == "" {
				msg = strings.TrimSpace(string(data))
			}
			apiErr := &APIError{Status: resp.StatusCode, Code: code, Message: msg}
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				apiErr.RetryAfter = d
			}
			return data, apiErr
		}
		return data, nil
	}
}

// GatewayProxy forwards one raw gateway API call under this node's
// identity for the daemon's loopback /gateway endpoint. Unlike do(),
// a non-2xx MB answer is returned as (status, body, nil): the local
// caller must see the real refusal (report gate 403, approval, ...)
// verbatim. Only transport failure / missing key is an error. The
// access key is attached here and never returned or logged. No 429
// auto-retry: a generic proxied write/exec must not be silently
// re-sent by the node; the caller decides.
func (c *MBClient) GatewayProxy(ctx context.Context, method, path string, body json.RawMessage) (int, []byte, error) {
	tok := ""
	if c.Token != nil {
		tok = c.Token()
	}
	if tok == "" {
		return 0, nil, fmt.Errorf("no access key stored yet: finish onboarding first")
	}
	var reader io.Reader
	if len(body) > 0 && string(body) != "null" {
		reader = bytes.NewReader(body)
	}
	clone := *c
	clone.HTTP = &http.Client{Timeout: 120 * time.Second}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if reader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := clone.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, gatewayMaxBody))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, data, nil
}

// Health checks gateway reachability (no auth, no secrets exposed).
func (c *MBClient) Health(ctx context.Context) (map[string]any, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/health", nil, false, true)
}

// KnockResult is a successful pairing exchange. Note the absence of
// any credential: the user copies the access key from the MB account
// row into the secure dialog, and the node stores it via IdentityStore.
type KnockResult struct {
	Approved       bool
	Gateway        string
	NetworkEnabled bool
	Next           string
}

// Knock performs one pairing exchange attempt. The server blocks up to
// ~110s waiting for the user to approve, so the HTTP client timeout is
// raised for this call. A 408 APIError means "still waiting, retry
// with the same code" — see KnockWait.
func (c *MBClient) Knock(ctx context.Context, code, name, device string) (KnockResult, error) {
	clone := *c
	clone.HTTP = &http.Client{Timeout: 130 * time.Second}
	out, err := clone.do(ctx, http.MethodPost, "/api/v1/pairing/exchange", map[string]any{
		"code": code, "name": name, "device": device,
	}, false, false)
	if err != nil {
		return KnockResult{}, err
	}
	res := KnockResult{}
	res.Approved, _ = out["approved"].(bool)
	res.Gateway, _ = out["gateway"].(string)
	res.NetworkEnabled, _ = out["network_enabled"].(bool)
	res.Next, _ = out["next"].(string)
	return res, nil
}

// KnockWait retries Knock on 408 (user has not decided yet) until
// approval, rejection, or ctx ends. Invite codes expire server-side
// (30 min), so callers should bound ctx accordingly.
func (c *MBClient) KnockWait(ctx context.Context, code, name, device string) (KnockResult, error) {
	for {
		res, err := c.Knock(ctx, code, name, device)
		if err == nil {
			return res, nil
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusRequestTimeout {
			select {
			case <-ctx.Done():
				return KnockResult{}, ctx.Err()
			case <-time.After(2 * time.Second):
				continue
			}
		}
		return KnockResult{}, err
	}
}

// Report forwards a plan/narrative report. The payload is passed
// through as-is so the node never lags MB's report schema; MB
// validates (Chinese text required, doing/narrative required).
func (c *MBClient) Report(ctx context.Context, payload map[string]any) (map[string]any, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/report", payload, true, true)
}

// Heartbeat sends a sentinel/keepalive heartbeat for a task.
// filesChanged must reflect real observed changes; a bare timer tick
// uses phase "alive" with filesChanged 0 and does not count as
// progress on the MB side.
func (c *MBClient) Heartbeat(ctx context.Context, taskID, phase, detail string, filesChanged int) (map[string]any, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/heartbeat", map[string]any{
		"task_id": taskID, "phase": phase, "detail": detail, "files_changed": filesChanged,
	}, true, true)
}

// HeartbeatSignals sends one multi-source sentinel batch (item 1):
// effective changed paths, diff lines, child CPU/IO deltas and
// tool-call increments. Zero fields are omitted by MB judgement —
// an all-zero batch moves no clock there.
func (c *MBClient) HeartbeatSignals(ctx context.Context, taskID, detail string, changedPaths []string, diffLines int, cpuMs, ioBytes int64, toolDelta int) (map[string]any, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/heartbeat", map[string]any{
		"task_id": taskID, "phase": "local-work", "detail": detail,
		"files_changed": len(changedPaths), "changed_paths": changedPaths,
		"diff_lines": diffLines, "child_cpu_ms": cpuMs, "child_io_bytes": ioBytes,
		"tool_calls_delta": toolDelta,
	}, true, true)
}

// NodeStatus posts this node's registry status to MuseBridge
// (POST /api/v1/node/status, Bearer auth). The node console page
// merges it with the account list; stale nodes show offline.
func (c *MBClient) NodeStatus(ctx context.Context, payload map[string]any) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/node/status", payload, true, true)
	return err
}

// Verify checks the stored access key against the auth-only identity
// endpoint (GET /api/v1/whoami). "Key stored" must never be reported
// as "onboarded" without this: a wrong/revoked key fails here. It
// deliberately avoids /roots, which depends on 1MCP being up.
func (c *MBClient) Verify(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/api/v1/whoami", nil, true, true)
	return err
}

// ClaimJobs polls MB for jobs addressed to this node that are approved
// and claimable. Pending-approval exec jobs are never returned.
func (c *MBClient) ClaimJobs(ctx context.Context) ([]MeshJob, error) {
	out, err := c.do(ctx, http.MethodPost, "/api/v1/node/jobs/claim", map[string]any{}, true, true)
	if err != nil {
		return nil, err
	}
	data, _ := json.Marshal(out["jobs"])
	var jobs []MeshJob
	if err := json.Unmarshal(data, &jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}

// JobResult reports a claimed job's outcome back to MB.
func (c *MBClient) JobResult(ctx context.Context, id string, ok bool, result, errText string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/node/jobs/"+url.PathEscape(id)+"/result",
		map[string]any{"ok": ok, "result": result, "error": errText}, true, true)
	return err
}

// SubmitMeshJob sends a task description or exec request to a peer node.
func (c *MBClient) SubmitMeshJob(ctx context.Context, payload map[string]any) (map[string]any, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/mesh/submit", payload, true, true)
}

// MeshJobStatus polls one job this node sent or received.
func (c *MBClient) MeshJobStatus(ctx context.Context, id string) (map[string]any, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/mesh/jobs/"+url.PathEscape(id), nil, true, true)
}

// MeshPeer is one row of the MB mesh roster (GET
// /api/v1/mesh/peers): every account/node MB knows, so a sender
// can pick a target by account_id, account name or node name
// instead of guessing. Name is the account name, NodeName the
// node's own name (reported via node status; may equal Name).
// Status is the account state: "active" normally, anything else
// (e.g. "disabled") means the account is switched off, which is
// not the same as merely offline. Self marks the calling node.
type MeshPeer struct {
	AccountID string `json:"account_id"`
	Name      string `json:"name"`
	NodeName  string `json:"node_name,omitempty"`
	Status    string `json:"status,omitempty"`
	Online    bool   `json:"online"`
	VirtualIP string `json:"virtual_ip"`
	NetworkUp bool   `json:"network_up"`
	Version   string `json:"version,omitempty"`
	Self      bool   `json:"self"`
}

// ErrPeersUnsupported means MB answered 404 for the peers roster:
// an MB build older than the endpoint. The message is the human
// explanation shown to the user; branch on the sentinel, not text.
var ErrPeersUnsupported = errors.New("MuseBridge 版本太旧，没有节点名单接口（GET /api/v1/mesh/peers 返回 404）：请先把 MuseBridge 升级到支持该接口的版本，再重试 musemesh peers；升级前传文件只能填 account_id")

// MeshPeers fetches the roster. The canonical envelope is
// {"peers":[...]}; a bare array (or nodes/accounts key) is also
// accepted so a minor MB-side envelope difference cannot break
// the node. A 404 maps to ErrPeersUnsupported.
func (c *MBClient) MeshPeers(ctx context.Context) ([]MeshPeer, error) {
	data, err := c.doBytes(ctx, http.MethodGet, "/api/v1/mesh/peers", nil, true, true)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
			return nil, ErrPeersUnsupported
		}
		return nil, err
	}
	var bare []MeshPeer
	if json.Unmarshal(data, &bare) == nil {
		return bare, nil
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("mesh peers response is not JSON: %w", err)
	}
	for _, key := range []string{"peers", "nodes", "accounts"} {
		raw, ok := env[key]
		if !ok {
			continue
		}
		var peers []MeshPeer
		if err := json.Unmarshal(raw, &peers); err != nil {
			return nil, fmt.Errorf("mesh peers %q is not a list: %w", key, err)
		}
		return peers, nil
	}
	return nil, fmt.Errorf("mesh peers response has no peers list: %s", strings.TrimSpace(string(data)))
}

// FormatPeers renders the roster as a plain table for
// `musemesh peers`: name (with the node name appended when it
// differs from the account name, since either works as a
// send-file target), state, virtual IP, account_id (the
// unambiguous target) and a self marker. A non-active status
// shows as 已停用, never just 离线: a disabled account will not
// come back by waiting, and the sender must know the difference.
func FormatPeers(peers []MeshPeer) string {
	if len(peers) == 0 {
		return "（名单为空：MB 还没有任何节点）\n"
	}
	// Display width, not bytes: CJK names are double-width and
	// fmt's %-Ns pads by byte count, which would skew the table.
	width := func(s string) int {
		w := 0
		for _, r := range s {
			if r > 0x2e7f {
				w += 2
			} else {
				w++
			}
		}
		return w
	}
	pad := func(s string, w int) string {
		if d := w - width(s); d > 0 {
			return s + strings.Repeat(" ", d)
		}
		return s
	}
	displayName := func(p MeshPeer) string {
		if p.NodeName != "" && p.NodeName != p.Name {
			return p.Name + "（节点 " + p.NodeName + "）"
		}
		return p.Name
	}
	nameW, ipW := width("NAME"), width("VIRTUAL_IP")
	for _, p := range peers {
		nameW = max(nameW, width(displayName(p)))
		ipW = max(ipW, width(p.VirtualIP))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s  %s  %s\n", pad("NAME", nameW), pad("ONLINE", 6), pad("VIRTUAL_IP", ipW), "ACCOUNT_ID")
	for _, p := range peers {
		online := "离线"
		if p.Online {
			online = "在线"
		}
		if p.Status != "" && p.Status != "active" {
			online = "已停用"
		}
		self := ""
		if p.Self {
			self = "  * 本节点"
		}
		fmt.Fprintf(&b, "%s  %s  %s  %s%s\n", pad(displayName(p), nameW), pad(online, 6), pad(p.VirtualIP, ipW), p.AccountID, self)
	}
	return b.String()
}

// SendMeshFile uploads a local file to the MB spool for delivery to a
// peer node. The SHA256 is computed here and verified by MB and again
// by the receiver.
func (c *MBClient) SendMeshFile(ctx context.Context, to, path string) (map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	_ = f.Close()
	tok := ""
	if c.Token != nil {
		tok = c.Token()
	}
	if tok == "" {
		return nil, fmt.Errorf("no access key stored yet: finish onboarding first")
	}
	q := url.Values{"to": {to}, "name": {pathBase(path)}, "sha256": {hex.EncodeToString(h.Sum(nil))}}
	clone := *c
	clone.HTTP = &http.Client{Timeout: 10 * time.Minute}
	// 429 = concurrency slot refused before any spool write
	// (protocol.md), so re-sending is safe. Reopen per attempt:
	// the transport closes the request body file after each Do.
	for attempt := 0; ; attempt++ {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			c.BaseURL+"/api/v1/mesh/send-file?"+q.Encode(), f)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/octet-stream")
		// Expect: 100-continue (protocol v1): MB runs every refusal
		// check (permission/size/concurrency/quota) before reading
		// the body, so with this header a refused large upload gets
		// its 403/413/429/507 response cleanly instead of the
		// connection resetting mid-body and hiding the status.
		req.Header.Set("Expect", "100-continue")
		resp, err := clone.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt < c.retryLimit() {
			if err := c.sleep(ctx, retryWait(attempt, resp.Header.Get("Retry-After"))); err != nil {
				return nil, err
			}
			continue
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg, _ := out["error"].(string)
			apiErr := &APIError{Status: resp.StatusCode, Message: msg}
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				apiErr.RetryAfter = d
			}
			return out, apiErr
		}
		return out, nil
	}
}

func pathBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// DownloadMeshFile streams a spooled file addressed to this node.
func (c *MBClient) DownloadMeshFile(ctx context.Context, jobID string) (io.ReadCloser, error) {
	tok := ""
	if c.Token != nil {
		tok = c.Token()
	}
	if tok == "" {
		return nil, fmt.Errorf("no access key stored yet")
	}
	clone := *c
	clone.HTTP = &http.Client{Timeout: 10 * time.Minute}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			c.BaseURL+"/api/v1/mesh/files/"+url.PathEscape(jobID), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := clone.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < c.retryLimit() {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if err := c.sleep(ctx, retryWait(attempt, resp.Header.Get("Retry-After"))); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			apiErr := &APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(data))}
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				apiErr.RetryAfter = d
			}
			return nil, apiErr
		}
		return resp.Body, nil
	}
}
