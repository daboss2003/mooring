package edge

import (
	"os"
	"syscall"
)

const fileIdentityAvailable = true

func fileIdentity(fi os.FileInfo) (fileID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	// #nosec G115 -- dev only identifies the file: it is compared for equality with another fileIdentity, converted the same way
	return fileID{dev: uint64(st.Dev), ino: st.Ino, size: st.Size, mode: uint32(st.Mode), uid: st.Uid,
		mtime: syscall.TimespecToNsec(st.Mtimespec), ctime: syscall.TimespecToNsec(st.Ctimespec)}, true
}
