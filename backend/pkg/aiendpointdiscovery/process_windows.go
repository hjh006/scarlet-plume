package aiendpointdiscovery

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

func nativeProcessNames(add func(string)) string {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return Unavailable
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	err = windows.Process32First(snapshot, &entry)
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return Complete
	}
	if err != nil {
		return Unavailable
	}
	for count := 0; err == nil; count++ {
		if count >= maxProcesses {
			return Partial
		}
		add(windows.UTF16ToString(entry.ExeFile[:]))
		err = windows.Process32Next(snapshot, &entry)
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return Complete
	}
	return Partial
}
