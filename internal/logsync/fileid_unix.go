//go:build !windows

package logsync

import (
	"fmt"
	"os"
	"syscall"
)

// fileID names the file itself rather than its path, so a file that was renamed by a rotation is still recognised. It is empty when the platform gives no stable identity.
func fileID(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x-%x", uint64(stat.Dev), uint64(stat.Ino)) //nolint:unconvert // the field widths differ between platforms
}
