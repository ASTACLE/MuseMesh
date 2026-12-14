package musemesh

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEffectiveDiffIgnoresCommentBlankAndTouch(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "a.go")
	if err := os.WriteFile(f, []byte("package a\n\n// hello\nfunc A() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := TakeRichSnapshot(dir)
	// Comment + blank only change.
	if err := os.WriteFile(f, []byte("package a\n\n\n// changed comment\n// more\nfunc A() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, _ := TakeRichSnapshot(dir)
	if paths, _ := EffectiveDiff(before, after); len(paths) != 0 {
		t.Fatalf("comment/blank-only change counted: %v", paths)
	}
	// Real code change.
	if err := os.WriteFile(f, []byte("package a\nfunc A() { println(1) }\nfunc B() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	after2, _ := TakeRichSnapshot(dir)
	paths, lines := EffectiveDiff(after, after2)
	if len(paths) != 1 || lines < 1 {
		t.Fatalf("real change missed: paths=%v lines=%d", paths, lines)
	}
	// Churn dirs excluded by base snapshot.
	_ = os.MkdirAll(filepath.Join(dir, "tmp"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "tmp", "x.txt"), []byte("junk"), 0o644)
	after3, _ := TakeRichSnapshot(dir)
	if paths, _ := EffectiveDiff(after2, after3); len(paths) != 0 {
		t.Fatalf("tmp churn counted: %v", paths)
	}
}

func TestMeasureChildWorkSelf(t *testing.T) {
	// The test process cwd is the package dir; measuring it must
	// find at least ourselves on Linux, zero elsewhere (honest).
	wd, _ := os.Getwd()
	tot := MeasureChildWork(wd)
	if _, err := os.Stat("/proc/self/stat"); err == nil && tot.Procs == 0 {
		t.Fatal("linux: expected to measure own process")
	}
}
