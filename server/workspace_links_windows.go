//go:build windows

package server

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func workspaceFileLinkCount(file *os.File) (uint64, error) {
	// SMB servers can report NumberOfLinks=1 for a file with two names.
	// Resolve the volume from this open handle and refuse remote volumes.
	const fileNameOpened = 0x8
	path := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &path[0], uint32(len(path)), fileNameOpened)
	if err != nil {
		return 0, err
	}
	if n == 0 || n >= uint32(len(path)) {
		return 0, fmt.Errorf("workspace volume path unavailable")
	}
	name := syscall.UTF16ToString(path[:n])
	if strings.HasPrefix(strings.ToUpper(name), `\\?\UNC\`) {
		return 0, fmt.Errorf("workspace files on remote volumes are not supported")
	}
	if strings.HasPrefix(name, `\\?\`) && len(name) >= 6 && name[5] == ':' {
		name = name[4:]
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	volume := make([]uint16, 32768)
	if err := windows.GetVolumePathName(namePtr, &volume[0], uint32(len(volume))); err != nil {
		return 0, err
	}
	driveType := windows.GetDriveType(&volume[0])
	if driveType != windows.DRIVE_FIXED && driveType != windows.DRIVE_REMOVABLE && driveType != windows.DRIVE_RAMDISK {
		return 0, fmt.Errorf("workspace volume type %d is not supported", driveType)
	}
	var stat struct {
		AllocationSize int64
		EndOfFile      int64
		NumberOfLinks  uint32
		DeletePending  byte
		Directory      byte
		_              [2]byte
	}
	if err := windows.GetFileInformationByHandleEx(windows.Handle(file.Fd()), windows.FileStandardInfo, (*byte)(unsafe.Pointer(&stat)), uint32(unsafe.Sizeof(stat))); err != nil {
		return 0, err
	}
	return uint64(stat.NumberOfLinks), nil
}
