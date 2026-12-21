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
	return fileID{dev: uint64(st.Dev), ino: st.Ino, size: st.Size, mode: uint32(st.Mode), uid: st.Uid,
		mtime: syscall.TimespecToNsec(st.Mtimespec), ctime: syscall.TimespecToNsec(st.Ctimespec)}, true
}
