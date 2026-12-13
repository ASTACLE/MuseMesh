package procwin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The gateway is a GUI process with no console. Every console
// child it spawns without CREATE_NO_WINDOW flashes a black
// window on the user's desktop (exec_diff.go git snapshots did
// this 6x per exec job, 2026-12-13). Guard: every exec.Command
// in non-test source must hide the window nearby — procwin.Hide
// or an explicit HideWindow SysProcAttr.
func TestEveryExecCommandHidesWindow(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			name := info.Name()
			if name == "node_modules" || name == ".git" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			if !strings.Contains(line, "exec.Command") {
				continue
			}
			end := i + 16
			if end > len(lines) {
				end = len(lines)
			}
			window := strings.Join(lines[i:end], "\n")
			if !strings.Contains(window, "procwin.Hide(") &&
				!strings.Contains(window, "HideWindow: true") {
				t.Errorf("%s:%d: exec.Command without window hiding nearby: %s",
					path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
