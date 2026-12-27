package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Never replace an existing user file, even if it appeared after staging.
func placeOriginal(source, target string) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.MoveFile(from, to)
}

func (u *updater) swapAdoption(a adoption, retained string) error {
	// Windows blocks a directory rename when it is a working directory.
	// Preserve an independent recovery command for the interval with no root.
	if cwd, err := os.Getwd(); err != nil {
		return err
	} else if pathWithin(u.root, cwd) {
		if err := os.Chdir(filepath.Dir(u.root)); err != nil {
			return err
		}
	}
	script := fmt.Sprintf("$ErrorActionPreference = 'Stop'\r\n$State = Split-Path -Parent $MyInvocation.MyCommand.Path\r\n$Root = $State.Substring(0, $State.Length - 7)\r\n& (Join-Path $State 'versions\\%s\\subconverter-update.exe') recover --root $Root\r\nexit $LASTEXITCODE\r\n", programDirectory(a.New))
	temp, err := os.CreateTemp(u.stateDir, ".adoption-recovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.WriteString(script); err == nil {
		err = temp.Sync()
	}
	if err = errors.Join(err, temp.Close()); err != nil {
		return err
	}
	if err := os.Rename(temp.Name(), filepath.Join(u.stateDir, "recover.ps1")); err != nil {
		return err
	}
	if err := os.Rename(u.root, retained); err != nil {
		return fmt.Errorf("retain the temporary v2 shell (close applications using %s): %w", u.root, err)
	}
	return nil
}
