//go:build linux && !android

package aiendpointdiscovery

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

func nativeProcessNames(add func(string)) string {
	proc, err := os.Open("/proc")
	if err != nil {
		return Unavailable
	}
	defer proc.Close()
	entries, err := proc.ReadDir(maxProcesses + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return Unavailable
	}
	status := Complete
	if len(entries) > maxProcesses {
		entries, status = entries[:maxProcesses], Partial
	}
	for _, entry := range entries {
		name := entry.Name()
		if _, err := strconv.ParseUint(name, 10, 32); !entry.IsDir() || err != nil {
			continue
		}
		exe, err := os.Readlink(filepath.Join("/proc", name, "exe"))
		if err != nil {
			// Kernel threads and processes that exited have no executable.
			if !errors.Is(err, os.ErrNotExist) {
				status = Partial
			}
			continue
		}
		add(filepath.Base(exe))
	}
	return status
}
