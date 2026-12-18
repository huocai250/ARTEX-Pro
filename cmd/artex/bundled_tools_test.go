package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrependExistingDirsDeduplicates(t *testing.T) {
	sep := string(os.PathListSeparator)
	current := strings.Join([]string{"/usr/bin", "/tools/zap", "/bin"}, sep)
	got := prependExistingDirs(current, []string{"/tools/zap", "/tools/nuclei", "/tools/nuclei"})
	want := strings.Join([]string{"/tools/zap", "/tools/nuclei", "/usr/bin", "/bin"}, sep)
	if got != want {
		t.Fatalf("prependExistingDirs() = %q, want %q", got, want)
	}
}

func TestPrependExistingDirsHandlesEmptyPath(t *testing.T) {
	got := prependExistingDirs("", []string{filepath.Join("tools", "zap")})
	if got != filepath.Join("tools", "zap") {
		t.Fatalf("prependExistingDirs() = %q", got)
	}
}
