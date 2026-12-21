//go:build !linux && !darwin

package edge

import "os"

// No file identity here: every check hashes the file.
const fileIdentityAvailable = false

func fileIdentity(os.FileInfo) (fileID, bool) { return fileID{}, false }
