//go:build !unix

package serverinfo

import "os"

// readFlags opens a file for Read.
const readFlags = os.O_RDONLY
