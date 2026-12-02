//go:build windows

package logsync

import "os"

// fileID is empty on Windows, where the identity of an open file is not read here. The syncer then follows the file by its name, so lines rotated away between two reads are not uploaded.
func fileID(os.FileInfo) string { return "" }
