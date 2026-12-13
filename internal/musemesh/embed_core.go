package musemesh

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// Embedded easytier-core extraction. The binary itself is NOT in git:
// release builds fetch the official easytier-core for the target
// platform, verify its checksum, place it at
// internal/musemesh/assets/easytier-core and build with
// -tags musemesh_embed (see embed_core_tag.go). Dev builds have no
// embedded core and resolve core_path / beside-binary / PATH instead
// (community research: docs/musemesh-research.md).

// extractCore writes embedded core bytes to dest (0755) if missing or
// different, returning dest. Writing beside the state dir (not /tmp)
// avoids noexec temp mounts on hardened cloud images.
func extractCore(data []byte, dest string) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("no embedded easytier-core in this build")
	}
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	if existing, err := os.ReadFile(dest); err == nil {
		esum := sha256.Sum256(existing)
		if hex.EncodeToString(esum[:]) == want {
			return dest, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", err
	}
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o755); err != nil { // umask may strip bits
		return "", err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", err
	}
	return dest, nil
}
