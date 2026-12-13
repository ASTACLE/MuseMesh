//go:build ignore

// sign-manifest is the release-side companion for MuseMesh
// auto-update (docs/release-signing.md). It is NOT part of the node
// tool: the private signing key must never live on a node.
//
//	go run tools/sign-manifest.go keygen -out /path/to/release.key
//	go run tools/sign-manifest.go sign -key /path/to/release.key \
//	    -version v0.1.1 -url https://.../musemesh-v0.1.1-linux-amd64 \
//	    -file dist/musemesh-v0.1.1-linux-amd64 > manifest.json
//
// Key file format: one line, base64 of the 64-byte ed25519 private
// key (a 32-byte seed is also accepted when signing). The private
// key is read from the file only — never argv, never printed.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sign-manifest: "+format+"\n", args...)
	os.Exit(1)
}

func pubFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "private key output path (must not exist)")
	_ = fs.Parse(args)
	if *out == "" {
		fatal("keygen needs -out PATH")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fatal("generate key: %v", err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatal("create key file (refusing to overwrite): %v", err)
	}
	if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv)); err != nil {
		fatal("write key file: %v", err)
	}
	if err := f.Close(); err != nil {
		fatal("close key file: %v", err)
	}
	fmt.Println("private key written to", *out, "(0600, keep offline, never commit/chat)")
	fmt.Println("update_pubkey (base64):", base64.StdEncoding.EncodeToString(pub))
	fmt.Println("public key fingerprint (sha256[:8]):", pubFingerprint(pub))
}

func loadPrivateKey(path string) ed25519.PrivateKey {
	data, err := os.ReadFile(path)
	if err != nil {
		fatal("read key file: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		fatal("key file is not base64: %v", err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw)
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw)
	default:
		fatal("key file decodes to %d bytes, want %d (private) or %d (seed)",
			len(raw), ed25519.PrivateKeySize, ed25519.SeedSize)
		return nil
	}
}

func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	version := fs.String("version", "", "manifest version, e.g. v0.1.1")
	rawURL := fs.String("url", "", "download URL of the binary")
	file := fs.String("file", "", "local binary file to hash")
	_ = fs.Parse(args)
	if *keyPath == "" || *version == "" || *rawURL == "" || *file == "" {
		fatal("sign needs -key, -version, -url and -file")
	}
	priv := loadPrivateKey(*keyPath)
	data, err := os.ReadFile(*file)
	if err != nil {
		fatal("read binary: %v", err)
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	// Signed bytes must match internal/musemesh manifestSignedBytes:
	// version + "\n" + lowercase sha256 hex + "\n" + url
	signed := []byte(*version + "\n" + shaHex + "\n" + *rawURL)
	manifest := map[string]string{
		"version":   *version,
		"url":       *rawURL,
		"sha256":    shaHex,
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signed)),
	}
	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fatal("marshal manifest: %v", err)
	}
	fmt.Println(string(out))
	pub := priv.Public().(ed25519.PublicKey)
	fmt.Fprintf(os.Stderr, "signed %s with key fingerprint %s\n", *version, pubFingerprint(pub))
}

func main() {
	if len(os.Args) < 2 {
		fatal("usage: sign-manifest <keygen|sign> [flags]")
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	default:
		fatal("unknown command %q (keygen|sign)", os.Args[1])
	}
}
