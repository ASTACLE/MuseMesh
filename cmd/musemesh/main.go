// Command musemesh is the MuseMesh node tool. One binary, deployed on
// each Muse cloud computer; see docs/musemesh.md and
// docs/cloud-agent-design.md.
//
// Subcommands:
//
//	musemesh onboard             pairing v2 one-command onboarding: invite
//	                             code from stdin, knock, decrypt bundle,
//	                             store identity+network config, verify
//	musemesh run                 run the node daemon (network+sentinel+local API)
//	musemesh knock               legacy v1 pairing knock; invite code from stdin
//	musemesh set-key             read access key (and optional link secret)
//	                             from stdin, store encrypted; never argv
//	musemesh status              print local daemon /status, or offline state
//	musemesh peers               print the MB mesh roster (send-file targets)
//	musemesh version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ASTACLE/MuseMesh/internal/musemesh"
)

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "onboard":
		err = cmdOnboard(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "knock":
		err = cmdKnock(os.Args[2:])
	case "set-key":
		err = cmdSetKey(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "peers":
		err = cmdPeers(os.Args[2:])
	case "install-service":
		err = cmdInstallService(os.Args[2:])
	case "update-check":
		err = cmdUpdateCheck(os.Args[2:])
	case "version":
		fmt.Println("musemesh", musemesh.Version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "musemesh:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: musemesh <onboard|run|knock|set-key|status|peers|install-service|update-check|version> [--home DIR]")
	fmt.Fprintln(os.Stderr, "  onboard [--force] [--no-verify] [--run]   invite code from stdin; knock v2, decrypt bundle, store, verify")
	fmt.Fprintln(os.Stderr, "  knock / set-key                           legacy v1 fallback, secrets from stdin")
}

func loadHome(args []string, extra func(fs *flag.FlagSet)) (string, musemesh.Config, *flag.FlagSet, error) {
	fs := flag.NewFlagSet("musemesh", flag.ContinueOnError)
	homeFlag := fs.String("home", "", "node state directory (default ~/.musemesh or $MUSEMESH_HOME)")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return "", musemesh.Config{}, fs, err
	}
	home, err := musemesh.HomeDir(*homeFlag)
	if err != nil {
		return "", musemesh.Config{}, fs, err
	}
	cfg, err := musemesh.LoadConfig(home)
	return home, cfg, fs, err
}

// cmdOnboard is the one-command v2 onboarding: invite code from
// stdin (never argv, never logged), node keypair generated locally,
// knock via the https relay, wait for approval in MuseBridge,
// decrypt the sealed bundle, persist identity + network config,
// then verify whoami + report a plan. Idempotent: an already
// onboarded node re-verifies without consuming a new invite
// (--force re-knocks). --run hands over to the daemon afterwards.
func cmdOnboard(args []string) error {
	var force, noVerify, runAfter bool
	home, cfg, _, err := loadHome(args, func(fs *flag.FlagSet) {
		fs.BoolVar(&force, "force", false, "re-knock even if already onboarded")
		fs.BoolVar(&noVerify, "no-verify", false, "skip network/whoami/report verification")
		fs.BoolVar(&runAfter, "run", false, "start the daemon after onboarding")
	})
	if err != nil {
		return err
	}
	// Invite code via stdin, never argv. Empty stdin is fine when
	// already onboarded (idempotent re-verify).
	scanner := bufio.NewScanner(os.Stdin)
	code := ""
	if scanner.Scan() {
		code = scanner.Text()
	}
	// Cover the full 30-minute invite window plus margin.
	ctx, cancel := context.WithTimeout(context.Background(), 32*time.Minute)
	defer cancel()
	res, err := musemesh.Onboard(ctx, home, cfg, code, musemesh.OnboardOptions{
		Force:      force,
		SkipVerify: noVerify,
		Logf:       func(format string, a ...any) { fmt.Printf(format+"\n", a...) },
	})
	if res.KeyStored {
		fmt.Printf("musemesh: onboarded=%v key_stored=%v verified=%v account=%s virtual_ip=%s\n",
			res.KeyStored && res.Verified, res.KeyStored, res.Verified, res.AccountID, res.VirtualIP)
	}
	if err != nil {
		return err
	}
	if runAfter {
		fmt.Println("musemesh: starting daemon (musemesh run)...")
		d, derr := musemesh.NewDaemon(home, res.Config, log.Default())
		if derr != nil {
			return derr
		}
		rctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return d.Run(rctx)
	}
	fmt.Println("musemesh: next: musemesh run   (daemon: network+sentinel+heartbeat+local API)")
	fmt.Println("musemesh: check: musemesh status")
	return nil
}

func cmdRun(args []string) error {
	home, cfg, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	d, err := musemesh.NewDaemon(home, cfg, log.Default())
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx)
}

func cmdKnock(args []string) error {
	home, cfg, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	// Invite code via stdin, never argv (process list / shell history).
	scanner := bufio.NewScanner(os.Stdin)
	code := ""
	if scanner.Scan() {
		code = strings.TrimSpace(scanner.Text())
	}
	if code == "" {
		return fmt.Errorf("invite code required on stdin")
	}
	if err := musemesh.EnsureNodeName(home, &cfg); err != nil {
		return err
	}
	mb := musemesh.NewMBClient(cfg.MBURL, func() string { return "" })
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	fmt.Println("musemesh: knocking, waiting for approval in MuseBridge...")
	res, err := mb.KnockWait(ctx, code, cfg.NodeName, cfg.Device)
	if err != nil {
		return err
	}
	if res.Approved {
		store := musemesh.NewIdentityStore(home)
		id, _ := store.Load()
		id.Gateway, id.NetworkEnabled, id.ApprovedAt = res.Gateway, res.NetworkEnabled, time.Now()
		if err := store.Save(id); err != nil {
			return fmt.Errorf("persist knock result: %w", err)
		}
	}
	fmt.Printf("musemesh: approved=%v network_enabled=%v gateway=%s\n", res.Approved, res.NetworkEnabled, res.Gateway)
	fmt.Println("musemesh: next:", res.Next)
	fmt.Println("musemesh: then store the access key via secure input: musemesh set-key (reads stdin)")
	return nil
}

// cmdSetKey reads secrets from stdin, one per line:
//
//	line 1: MuseBridge access key
//	line 2: link secret (optional; empty line keeps existing)
//
// Stdin keeps secrets out of argv, shell history, and logs. In the
// official flow the user pastes into Muse's secure dialog and the
// agent pipes it here without the value entering chat.
func cmdSetKey(args []string) error {
	home, _, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	store := musemesh.NewIdentityStore(home)
	id, err := store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("existing identity unreadable, refusing to overwrite: %w", err)
	}
	scanner := bufio.NewScanner(os.Stdin)
	lines := []string{}
	for scanner.Scan() && len(lines) < 2 {
		lines = append(lines, strings.TrimSpace(scanner.Text()))
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(lines) == 0 || lines[0] == "" {
		return fmt.Errorf("no access key on stdin")
	}
	id.AccessKey = lines[0]
	if len(lines) > 1 && lines[1] != "" {
		id.LinkSecret = lines[1]
	}
	if id.ApprovedAt.IsZero() {
		id.ApprovedAt = time.Now()
	}
	if err := store.Save(id); err != nil {
		return err
	}
	fmt.Println("musemesh: identity stored encrypted at", home)
	return nil
}

func cmdStatus(args []string) error {
	home, cfg, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + cfg.Listen + "/status")
	if err != nil {
		// Daemon not running: report the honest on-disk state
		// (stored != verified; verified is unknown, reported
		// false with the reason) instead of inventing liveness.
		id, _ := musemesh.NewIdentityStore(home).Load()
		out, _ := json.MarshalIndent(map[string]any{
			"daemon_reachable":   false,
			"node":               cfg.NodeName,
			"account_id":         id.AccountID,
			"account_name":       id.AccountName,
			"key_stored":         id.AccessKey != "",
			"link_secret_stored": id.LinkSecret != "",
			"node_key_stored":    id.NodePrivateKey != "",
			"verified":           false,
			"verify_error":       "daemon not running; not checked",
			"onboarded":          false,
			"mb_url":             cfg.MBURL,
			"network": map[string]any{
				"enabled":      cfg.Network.Enabled,
				"ready":        cfg.NetworkReady(),
				"problem":      cfg.NetworkProblem(),
				"running":      false,
				"network_name": cfg.Network.NetworkName,
				"virtual_ip":   cfg.Network.VirtualIP,
				"peers":        cfg.Network.Peers,
			},
		}, "", "  ")
		fmt.Println(string(out))
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var pretty map[string]any
	if json.Unmarshal(data, &pretty) == nil {
		out, _ := json.MarshalIndent(pretty, "", "  ")
		fmt.Println(string(out))
		return nil
	}
	fmt.Println(string(data))
	return nil
}

// cmdPeers prints the MB mesh roster (name / online / virtual IP
// / account_id / self) so send-file and submit targets can be
// picked by name or id instead of guessed. It asks the local
// daemon first (GET /peers, which forwards with the node's key);
// with no daemon it calls MB directly with the stored key, and
// says so plainly when MB is unreachable that way (the MB
// address is usually the daemon's EasyTier forward).
func cmdPeers(args []string) error {
	home, cfg, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Daemon first.
	client := &http.Client{Timeout: 10 * time.Second}
	if resp, derr := client.Get("http://" + cfg.Listen + "/peers"); derr == nil {
		data, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil {
			return rerr
		}
		if resp.StatusCode == http.StatusOK {
			var out struct {
				Peers []musemesh.MeshPeer `json:"peers"`
			}
			if jerr := json.Unmarshal(data, &out); jerr != nil {
				return fmt.Errorf("daemon /peers response unreadable: %w", jerr)
			}
			fmt.Print(musemesh.FormatPeers(out.Peers))
			return nil
		}
		var out struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &out)
		if out.Error != "" {
			return errors.New(out.Error)
		}
		return fmt.Errorf("daemon /peers http %d", resp.StatusCode)
	}
	// No daemon: direct MB with the stored key.
	id, _ := musemesh.NewIdentityStore(home).Load()
	mb := musemesh.NewMBClient(cfg.MBURL, func() string { return id.AccessKey })
	peers, err := mb.MeshPeers(ctx)
	if err != nil {
		if errors.Is(err, musemesh.ErrPeersUnsupported) {
			return err
		}
		return fmt.Errorf("%w（守护没在跑时 MB 地址通常是守护的组网转发口，连不上先 `musemesh run` 再重试）", err)
	}
	fmt.Print(musemesh.FormatPeers(peers))
	return nil
}

// cmdInstallService writes the two self-recovery layers (systemd unit
// + fallback watchdog) into the node home. It activates nothing:
// activation needs the user's approval on that machine.
func cmdInstallService(args []string) error {
	home, cfg, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	out, err := musemesh.InstallServiceFiles(home, cfg, exe, "")
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

// cmdUpdateCheck reports whether a signed newer version exists.
// It never applies anything by itself.
func cmdUpdateCheck(args []string) error {
	home, cfg, _, err := loadHome(args, nil)
	if err != nil {
		return err
	}
	// Standalone check: must work before onboarding (no identity,
	// no network assignment yet) so a stuck node can still update.
	if cfg.UpdateManifestURL == "" || cfg.UpdatePubKey == "" {
		fmt.Println("musemesh: auto-update not configured (update_manifest_url/update_pubkey empty): updates refused, current", musemesh.Version)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	m, err := musemesh.CheckUpdate(ctx, home, cfg)
	if err != nil {
		return err
	}
	if m == nil {
		fmt.Println("musemesh: no update available (current", musemesh.Version+")")
		return nil
	}
	fmt.Printf("musemesh: signed update available: %s -> %s\n", musemesh.Version, m.Version)
	return nil
}
