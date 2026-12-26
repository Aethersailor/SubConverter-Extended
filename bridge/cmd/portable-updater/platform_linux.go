//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// v1 start.sh does not forward arguments. Use its bundled loader and search
// paths directly so the preference probe also works on a non-glibc host.
func firstHopCommand(ctx context.Context, root string) (*exec.Cmd, error) {
	for _, spec := range []struct{ arch, abi, loader string }{
		{"amd64", "x86_64-linux-gnu", "ld-linux-x86-64.so.2"},
		{"arm64", "aarch64-linux-gnu", "ld-linux-aarch64.so.1"},
		{"arm", "arm-linux-gnueabi", "ld-linux.so.3"},
		{"arm", "arm-linux-gnueabihf", "ld-linux-armhf.so.3"},
	} {
		if spec.arch != runtime.GOARCH {
			continue
		}
		dirs := []string{filepath.Join(root, "lib", spec.abi), filepath.Join(root, "usr/lib", spec.abi)}
		if runtime.GOARCH == "arm" {
			dirs = append(dirs, filepath.Join(root, "usr", spec.abi, "lib"))
		} else {
			dirs = append(dirs, filepath.Join(root, "lib64"))
		}
		dirs = append(dirs, filepath.Join(root, "lib"), filepath.Join(root, "usr/lib"))
		for _, dir := range dirs {
			loader := filepath.Join(dir, spec.loader)
			if info, err := os.Lstat(loader); err == nil && info.Mode().IsRegular() {
				return exec.CommandContext(ctx, loader, "--library-path", strings.Join(dirs, ":"), filepath.Join(root, "subconverter")), nil
			}
		}
	}
	return nil, errors.New("v1.16.1 bundled glibc loader not found")
}

func validationCommand(root, _ string) (*exec.Cmd, error) {
	command := exec.Command(filepath.Join(root, "start.sh"))
	command.Dir = root
	return command, nil
}

func requiresCleanRuntimeShutdown() bool {
	return true
}

func ownedScript(file *os.File, info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	var prefix [2]byte
	_, err := file.ReadAt(prefix[:], 0)
	return err == nil && string(prefix[:]) == "#!"
}

func canUpdateWhileRunning() bool {
	return true
}

func resolvePortableRoot(executable string) (string, error) {
	if root := os.Getenv("SUBCONVERTER_PORTABLE_ROOT"); root != "" {
		return filepath.Abs(root)
	}
	return filepath.Abs(filepath.Dir(executable))
}

func portableTarget() (portableTargetInfo, error) {
	architecture := ""
	switch runtime.GOARCH {
	case "amd64":
		architecture = "amd64"
	case "arm64":
		architecture = "arm64"
	case "arm":
		architecture = "armv7"
	default:
		return portableTargetInfo{}, fmt.Errorf("unsupported portable Linux architecture: %s", runtime.GOARCH)
	}
	return portableTargetInfo{
		Platform:     "linux",
		Architecture: architecture,
		AssetName:    "SubConverter-Extended-%s-linux-" + architecture + ".tar.gz",
	}, nil
}

func atomicSwapDirectories(left, right string) error {
	leftInfo, err := os.Lstat(left)
	if err != nil {
		return err
	}
	rightInfo, err := os.Lstat(right)
	if err != nil {
		return err
	}
	if !leftInfo.IsDir() || !rightInfo.IsDir() {
		return errors.New("atomic exchange requires two directories")
	}
	if pathWithin(left, right) || pathWithin(right, left) {
		return errors.New("portable exchange directories must not overlap")
	}
	if err := unix.Renameat2(unix.AT_FDCWD, left, unix.AT_FDCWD, right, unix.RENAME_EXCHANGE); err != nil {
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EOPNOTSUPP) {
			return fmt.Errorf("exchange portable roots: %w", err)
		}
		return swapDirectoriesByRename(left, right)
	}
	if err := syncExchangeParents(left, right); err != nil {
		return fmt.Errorf("%w: %w", errSwapIncomplete, err)
	}
	return nil
}

func swapDirectoriesByRename(left, right string) error {
	exchangeOld := right + ".exchange-old"
	if _, err := os.Lstat(exchangeOld); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("exchange backup must not already exist: %s: %v", exchangeOld, err)
	}
	// This executable and script remain reachable even while left is absent.
	if err := prepareLinuxRecovery(left); err != nil {
		return fmt.Errorf("prepare portable recovery worker: %w", err)
	}
	if err := os.Rename(left, exchangeOld); err != nil {
		return fmt.Errorf("move current portable root aside: %w", err)
	}
	if err := syncExchangeParents(left, exchangeOld); err != nil {
		return fmt.Errorf("%w: %w", errSwapIncomplete, err)
	}
	if err := os.Rename(right, left); err != nil {
		if restoreErr := os.Rename(exchangeOld, left); restoreErr != nil {
			return fmt.Errorf("%w: activate candidate: %v; restore current root: %w", errSwapIncomplete, err, restoreErr)
		}
		if syncErr := syncExchangeParents(left, exchangeOld); syncErr != nil {
			return fmt.Errorf("%w: activate candidate: %v; sync restored root: %w", errSwapIncomplete, err, syncErr)
		}
		return fmt.Errorf("activate portable candidate: %w", err)
	}
	if err := syncExchangeParents(left, right); err != nil {
		return fmt.Errorf("%w: %w", errSwapIncomplete, err)
	}
	if err := os.Rename(exchangeOld, right); err != nil {
		return fmt.Errorf("%w: retain previous portable root: %w", errSwapIncomplete, err)
	}
	if err := syncExchangeParents(left, right); err != nil {
		return fmt.Errorf("%w: %w", errSwapIncomplete, err)
	}
	return nil
}

func prepareLinuxRecovery(root string) error {
	stateDir := root + ".update"
	info, err := os.Lstat(stateDir)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("persistent updater path must be a real directory: %s: %v", stateDir, err)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	input, err := os.Open(executable)
	if err != nil {
		return err
	}
	defer input.Close()
	worker, err := os.CreateTemp(stateDir, ".recovery-worker-*")
	if err != nil {
		return err
	}
	defer os.Remove(worker.Name())
	_, copyErr := io.Copy(worker, input)
	if copyErr == nil {
		copyErr = worker.Chmod(0o700)
	}
	if copyErr == nil {
		copyErr = worker.Sync()
	}
	closeErr := worker.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(worker.Name(), filepath.Join(stateDir, "subconverter-update-recover")); err != nil {
		return err
	}
	// Derive root from the sibling state directory, so moving both stays supported.
	script := []byte("#!/bin/sh\nset -e\nSTATE=$(CDPATH='' cd -- \"$(dirname \"$0\")\" && pwd)\nSUBCONVERTER_PORTABLE_ROOT=${STATE%.update}\nexport SUBCONVERTER_PORTABLE_ROOT\ncd -- \"$STATE\"\nexec ./subconverter-update-recover recover\n")
	launcher, err := os.CreateTemp(stateDir, ".recovery-launcher-*")
	if err != nil {
		return err
	}
	defer os.Remove(launcher.Name())
	_, writeErr := launcher.Write(script)
	if writeErr == nil {
		writeErr = launcher.Chmod(0o700)
	}
	if writeErr == nil {
		writeErr = launcher.Sync()
	}
	closeErr = launcher.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(launcher.Name(), filepath.Join(stateDir, "recover.sh")); err != nil {
		return err
	}
	return syncDirectory(stateDir)
}

func processAlive(pid int) bool {
	if pid < 1 {
		return false
	}
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func terminateProcess(process *os.Process) error {
	if process == nil {
		return errors.New("runtime process is unavailable")
	}
	return process.Signal(syscall.SIGTERM)
}

func syncDirectory(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	directory := path
	if !info.IsDir() {
		directory = filepath.Dir(path)
	}
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Sync(); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTSUP) {
		return err
	}
	return nil
}
