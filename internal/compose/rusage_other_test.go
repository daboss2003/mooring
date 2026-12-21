//go:build !(darwin || linux)

package compose_test

import "os"

// maxRSS is unknown here.
func maxRSS(*os.ProcessState) int64 { return -1 }
