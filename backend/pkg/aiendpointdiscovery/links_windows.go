package aiendpointdiscovery

import (
	"os"
	"syscall"
)

func redirectedEntry(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || stat.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.Mode()&os.ModeSymlink != 0
}
