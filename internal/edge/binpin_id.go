package edge

import "time"

// fileID is one file at one moment: a replaced file (inode), a rewritten one (size, mtime, ctime) and
// a re-owned or re-moded one differ. ctime is what a process without root cannot set back.
type fileID struct {
	dev, ino     uint64
	size         int64
	mode         uint32
	uid          uint32
	mtime, ctime int64 // unix nanoseconds
}

// changed is the later of the file's modification and status-change times.
func (id fileID) changed() time.Time {
	return time.Unix(0, max(id.mtime, id.ctime))
}
