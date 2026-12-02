//go:build (!darwin && !linux && !windows) || android || ios

package aiendpointdiscovery

func nativeProcessNames(func(string)) string { return Unavailable }
