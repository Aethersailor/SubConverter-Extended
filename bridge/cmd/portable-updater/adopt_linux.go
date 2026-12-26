package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func placeOriginal(source, target string) error {
	err := unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) {
		// Link the staged copy exclusively. The caller unlinks the temporary name.
		return os.Link(source, target)
	}
	return err
}

func (u *updater) swapAdoption(_ adoption, _ string) error {
	return atomicSwapDirectories(u.root, u.rollbackRoot())
}
