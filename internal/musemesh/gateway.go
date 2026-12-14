package musemesh

// Local gateway proxy: POST /gateway {method, path, body} lets the
// local Muse process call the MuseBridge gateway API
// (roots/list/read/write/mkdir/search/exec/report/...) under this
// node's own identity, without the access key ever leaving the
// daemon. This is the channel that replaces handing the agent a
// raw token file: the key stays in the encrypted identity store,
// the daemon attaches it, and only loopback callers can ask.
//
// Guardrails:
//   - loopback callers only (checked per request, not just by the
//     listen address, so a misconfigured listen cannot widen it);
//   - path whitelist: /api/v1/ prefix only. Management surfaces
//     (/local/ etc.) are refused, as are absolute URLs, backslashes
//     and dot-segment traversal (raw or percent-encoded);
//   - method whitelist: GET/POST (the gateway API's verbs);
//   - the access key is attached by the daemon and never echoed
//     back or logged; MB's status code and JSON body pass through
//     unchanged so callers see the real gateway answer.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// gatewayMaxBody bounds a proxied request/response. File writes go
// through here, so it is larger than the 1MiB report cap, but still
// bounded so a local caller cannot park the daemon on a huge body.
const gatewayMaxBody = 16 << 20

type gatewayRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// validateGatewayPath enforces the /api/v1/ whitelist. The query
// string is allowed (list/read carry root/path there); the path
// part must be a clean absolute /api/v1/... with no traversal.
func validateGatewayPath(raw string) error {
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("path must be an absolute /api/v1/... path")
	}
	if strings.Contains(raw, "\\") || strings.Contains(raw, "://") {
		return fmt.Errorf("path must be a plain /api/v1/... path, not a URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("bad path: %w", err)
	}
	if u.Scheme != "" || u.Host != "" {
		return fmt.Errorf("path must not carry a scheme or host")
	}
	// u.Path is percent-decoded: %2e%2e shows up as .. here.
	if !strings.HasPrefix(u.Path, "/api/v1/") {
		return fmt.Errorf("path %q is outside the /api/v1/ whitelist", u.Path)
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("path must not contain dot segments")
		}
	}
	return nil
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// handleGateway: POST /gateway {method, path, body} -> MB response
// verbatim (status + body). Transport failure is a 502 with a human
// error; an MB refusal (403 report gate, 404, ...) is NOT an error
// here, it passes through so the caller can act on it.
func (d *Daemon) handleGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !isLoopbackRemote(r.RemoteAddr) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "gateway proxy is loopback only"})
		return
	}
	var req gatewayRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, gatewayMaxBody)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad json: " + err.Error()})
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method != http.MethodGet && method != http.MethodPost {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "method must be GET or POST"})
		return
	}
	if err := validateGatewayPath(req.Path); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	d.mu.Lock()
	d.toolCalls++
	d.mu.Unlock()
	status, data, err := d.mb.GatewayProxy(ctx, method, req.Path, req.Body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
