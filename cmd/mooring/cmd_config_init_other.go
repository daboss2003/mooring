//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

// cmdConfigInit needs flock, O_NOFOLLOW, link and file ownership; elsewhere the file is written by hand.
func cmdConfigInit(args []string) error {
	return usageError("config init is not available on this system; write the file by hand, then run: mooring config check")
}
