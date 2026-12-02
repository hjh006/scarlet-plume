//go:build darwin && !ios

package aiendpointdiscovery

import "golang.org/x/sys/unix"

func nativeProcessNames(add func(string)) string {
	processes, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return Unavailable
	}
	for index, process := range processes {
		if index >= maxProcesses {
			return Partial
		}
		add(unix.ByteSliceToString(process.Proc.P_comm[:]))
	}
	return Complete
}
