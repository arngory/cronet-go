//go:build with_purego

package cronet

import (
	"strings"
	"sync"
	"testing"
)

func TestDenyLoadBlocksSubsequentLoadLibrary(t *testing.T) {
	// Save and restore package-level loader state so this test stays isolated.
	origOnce := &loadOnce
	_ = origOnce
	loadOnce = sync.Once{}
	loadError = nil
	libHandle = 0
	t.Cleanup(func() {
		loadOnce = sync.Once{}
		loadError = nil
		libHandle = 0
	})

	err := DenyLoad("writable by non-root")
	if err == nil || !strings.Contains(err.Error(), "writable by non-root") {
		t.Fatalf("DenyLoad returned %v, want denial reason", err)
	}

	// Subsequent LoadLibrary calls (even with empty path or another path) must return the denial error.
	if err2 := LoadLibrary(""); err2 == nil || !strings.Contains(err2.Error(), "writable by non-root") {
		t.Fatalf("LoadLibrary after DenyLoad returned %v, want denial reason", err2)
	}
	if err3 := LoadLibrary("/usr/lib/libcronet.so"); err3 == nil || !strings.Contains(err3.Error(), "writable by non-root") {
		t.Fatalf("LoadLibrary(path) after DenyLoad returned %v, want denial reason", err3)
	}
}
