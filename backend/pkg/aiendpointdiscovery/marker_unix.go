//go:build unix

package aiendpointdiscovery

import "syscall"

// O_NONBLOCK prevents a racing replacement with a named pipe from blocking.
const markerOpenFlags = syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW
