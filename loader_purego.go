//go:build with_purego

package cronet

import "github.com/sagernet/cronet-go/internal/cronet"

func LoadLibrary(path string) error {
	return cronet.LoadLibrary(path)
}

// DenyLoad permanently prevents libcronet from being loaded in this process.
// Callers use it when a pre-load security check (such as file ownership or
// permissions on a shared library) fails so later lazy ensureLoaded() calls
// cannot fall back to searching LD_LIBRARY_PATH or system directories.
func DenyLoad(reason string) error {
	return cronet.DenyLoad(reason)
}
