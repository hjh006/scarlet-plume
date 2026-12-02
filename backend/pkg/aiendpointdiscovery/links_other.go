//go:build !windows

package aiendpointdiscovery

import "os"

func redirectedEntry(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }
