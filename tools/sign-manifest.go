//go:build ignore

// sign-manifest is the release-side companion for MuseMesh
// auto-update (docs/release-signing.md). It is NOT part of the node
// tool: the private signing key must never live on a node.
//
//	go run tools/sign-manifest.go keygen -out /path/to/release.key
//	go run tools/sign-manifest.go sign -key /path/to/release.key \
//	    -version v0.5.0 -url https://.../musemesh-v0.5.0-linux-amd64 \
//	    -file dist/musemesh-v0.5.0-linux-amd64 > manifest.json
//	go run tools/sign-manifest.go export -key /path/to/release.key \
//	    -which update -out musemesh-update-key.json   (passphrase: stdin)
//	go run tools/sign-manifest.go import -in musemesh-update-key.json \
//	    -out /path/to/release.key                     (passphrase: stdin)
//
// Export format is shared with MuseBridge's signing-key export
// (musemesh-key-export-v1, PBKDF2-HMAC-SHA256 + AES-256-GCM):
// an MB export restores here and vice versa. The passphrase is
// read from stdin (one line) or MUSEMESH_KEY_PASSPHRASE, never
// argv, never printed.
//
// Key file format: one line, base64 of the 64-byte ed25519 private
// key (a 32-byte seed is also accepted when signing). The private
// key is read from the file only — never argv, never printed.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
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
	pub := priv.Public().(ed25519.PublicKey)
	keyID := pubFingerprint(pub)
	issuedAt := time.Now().Unix()
	// Signed bytes must match internal/musemesh manifestSignedBytes
	// (v2): domain \n version \n sha256-lower \n url \n key_id \n issued_at
	signed := []byte(strings.Join([]string{
		"musemesh-update-manifest-v2", *version, shaHex, *rawURL,
		keyID, strconv.FormatInt(issuedAt, 10),
	}, "\n"))
	manifest := map[string]any{
		"version":   *version,
		"url":       *rawURL,
		"sha256":    shaHex,
		"key_id":    keyID,
		"issued_at": issuedAt,
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signed)),
	}
	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fatal("marshal manifest: %v", err)
	}
	fmt.Println(string(out))
	fmt.Fprintf(os.Stderr, "signed %s with key fingerprint %s\n", *version, keyID)
}

const (
	keyExportFormat   = "musemesh-key-export-v1"
	exportPBKDF2Iters = 600000
)

type keyExport struct {
	Format     string `json:"format"`
	Which      string `json:"which"`
	KeyID      string `json:"key_id"`
	PublicKey  string `json:"public_key"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func readPassphrase() string {
	if v := os.Getenv("MUSEMESH_KEY_PASSPHRASE"); v != "" {
		return v
	}
	fmt.Fprint(os.Stderr, "passphrase (one line, not echoed by this tool): ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

func exportKey(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	which := fs.String("which", "update", "bundle|update")
	out := fs.String("out", "", "encrypted export output path (must not exist)")
	_ = fs.Parse(args)
	if *keyPath == "" || *out == "" || (*which != "bundle" && *which != "update") {
		fatal("export needs -key, -which bundle|update and -out")
	}
	pass := readPassphrase()
	if len([]rune(pass)) < 12 {
		fatal("passphrase too short: use at least 12 characters")
	}
	priv := loadPrivateKey(*keyPath)
	pub := priv.Public().(ed25519.PublicKey)
	keyID := pubFingerprint(pub)
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		fatal("salt: %v", err)
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, exportPBKDF2Iters, 32)
	if err != nil {
		fatal("kdf: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		fatal("cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		fatal("gcm: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		fatal("nonce: %v", err)
	}
	aad := []byte(keyExportFormat + "\n" + *which + "\n" + keyID)
	exp := keyExport{
		Format: keyExportFormat, Which: *which, KeyID: keyID,
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
		KDF:        "pbkdf2-sha256",
		Iterations: exportPBKDF2Iters,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, priv, aad)),
	}
	data, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		fatal("marshal export: %v", err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatal("create export file (refusing to overwrite): %v", err)
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		fatal("write export: %v", err)
	}
	if err := f.Close(); err != nil {
		fatal("close export: %v", err)
	}
	fmt.Println("encrypted", *which, "key export written to", *out, "key_id", keyID)
	fmt.Println("store it in your password manager; the passphrase is not in the file")
}

func importKey(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	in := fs.String("in", "", "encrypted export file")
	out := fs.String("out", "", "private key output path (must not exist)")
	_ = fs.Parse(args)
	if *in == "" || *out == "" {
		fatal("import needs -in and -out")
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		fatal("read export: %v", err)
	}
	var exp keyExport
	if err := json.Unmarshal(data, &exp); err != nil {
		fatal("parse export: %v", err)
	}
	if exp.Format != keyExportFormat || exp.KDF != "pbkdf2-sha256" ||
		exp.Iterations < 100000 || exp.Iterations > 5000000 {
		fatal("not a %s file (or unsupported kdf parameters)", keyExportFormat)
	}
	pass := readPassphrase()
	salt, err := base64.StdEncoding.DecodeString(exp.Salt)
	if err != nil || len(salt) < 16 {
		fatal("export salt invalid")
	}
	nonce, err := base64.StdEncoding.DecodeString(exp.Nonce)
	if err != nil {
		fatal("export nonce invalid")
	}
	ct, err := base64.StdEncoding.DecodeString(exp.Ciphertext)
	if err != nil {
		fatal("export ciphertext invalid")
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, exp.Iterations, 32)
	if err != nil {
		fatal("kdf: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		fatal("cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		fatal("gcm: %v", err)
	}
	aad := []byte(keyExportFormat + "\n" + exp.Which + "\n" + exp.KeyID)
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		fatal("decrypt export failed (wrong passphrase or tampered file)")
	}
	if len(plain) != ed25519.PrivateKeySize {
		fatal("export does not contain an ed25519 private key")
	}
	priv := ed25519.PrivateKey(plain)
	if pubFingerprint(priv.Public().(ed25519.PublicKey)) != exp.KeyID {
		fatal("export key id does not match the contained key")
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
	fmt.Println("restored", exp.Which, "private key to", *out, "(0600) key_id", exp.KeyID)
}

func main() {
	if len(os.Args) < 2 {
		fatal("usage: sign-manifest <keygen|sign|export|import> [flags]")
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "export":
		exportKey(os.Args[2:])
	case "import":
		importKey(os.Args[2:])
	default:
		fatal("unknown command %q (keygen|sign)", os.Args[1])
	}
}
