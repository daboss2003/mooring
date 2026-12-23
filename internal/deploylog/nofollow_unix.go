//go:build unix

package deploylog

import "syscall"

// oNoFollow makes an open fail when the final path component is a symlink, so a log path can never be
// redirected outside the app's folder.
const oNoFollow = syscall.O_NOFOLLOW
