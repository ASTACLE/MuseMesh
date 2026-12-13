package musemesh

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Self-recovery, two layers (step 8, probe conclusion in the design
// doc): a systemd system service owns process liveness, and a Muse
// scheduled task is the fallback that restores everything (with the
// runtime proxy environment a bare service cannot see) after VM
// replacement. InstallServiceFiles only writes the standard files
// into the node home; activating them needs the user's approval card
// on that machine, so nothing here touches /etc or cron by itself.

// SystemdUnit renders the system-service unit for this node.
func SystemdUnit(exePath, home, user string, extraWritable ...string) string {
	writable := []string{home}
	for _, p := range extraWritable {
		if strings.TrimSpace(p) != "" {
			writable = append(writable, p)
		}
	}
	quoted := make([]string, len(writable))
	for i, p := range writable {
		quoted[i] = strconv.Quote(p)
	}
	return fmt.Sprintf(`[Unit]
Description=MuseMesh node tool
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
ExecStart="%s" run --home "%s"
Restart=always
RestartSec=5
# The node holds identity material; keep its filesystem view narrow.
ProtectSystem=strict
ReadWritePaths=%s
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, user, exePath, home, strings.Join(quoted, " "))
}

// WatchdogScript renders the fallback checker: if the local API does
// not answer, start the daemon detached. Meant to be run by a Muse
// scheduled task (which carries the proxy environment) every few
// minutes; safe to run when everything is already up.
func WatchdogScript(exePath, home, listen string) string {
	return fmt.Sprintf(`#!/bin/sh
# MuseMesh fallback watchdog: restore the node if it is down.
# Layer 2 of self-recovery; layer 1 is the systemd unit beside this file.
set -u
if curl -fsS --max-time 5 "http://%s/status" >/dev/null 2>&1; then
  exit 0
fi
mkdir -p %s
nohup %s run --home %s >>%s/musemesh.log 2>&1 &
echo "musemesh watchdog: node was down, restarted at $(date -Is)"
`, listen, home, exePath, home, home)
}

// InstallServiceFiles writes musemesh.service + watchdog.sh into home
// and returns human instructions. It never activates anything.
func InstallServiceFiles(home string, cfg Config, exePath, user string) (string, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	if user == "" {
		user = os.Getenv("USER")
	}
	unitPath := filepath.Join(home, "musemesh.service")
	if err := os.WriteFile(unitPath, []byte(SystemdUnit(exePath, home, user, cfg.ShareDir, cfg.WatchDir, filepath.Dir(exePath))), 0o600); err != nil {
		return "", err
	}
	watchPath := filepath.Join(home, "watchdog.sh")
	if err := os.WriteFile(watchPath, []byte(WatchdogScript(exePath, home, cfg.Listen)), 0o700); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("self-recovery files written (nothing activated yet):\n")
	b.WriteString("  layer 1 (systemd): " + unitPath + "\n")
	b.WriteString("    activate with approval: sudo cp " + unitPath + " /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now musemesh\n")
	b.WriteString("  layer 2 (fallback): " + watchPath + "\n")
	b.WriteString("    run it from a Muse scheduled task every 5-15 min; it restarts the node only when /status does not answer\n")
	b.WriteString("  note: a bare systemd service cannot see the runtime proxy environment; layer 2 is what restores the node after VM replacement\n")
	return b.String(), nil
}
