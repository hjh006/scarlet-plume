//go:build !unix

package aiendpointdiscovery

import "os"

const markerOpenFlags = os.O_RDONLY
