package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// Run both probes and the service with the libraries bundled for this build,
// including on hosts without a compatible system glibc.
func programCommand(ctx context.Context, programRoot string, origin bool, args ...string) (*exec.Cmd, error) {
	name := "subconverter"
	if origin {
		name = "sce-origin"
	}
	for _, spec := range []struct{ arch, abi, loader string }{
		{"amd64", "x86_64-linux-gnu", "ld-linux-x86-64.so.2"},
		{"arm64", "aarch64-linux-gnu", "ld-linux-aarch64.so.1"},
		{"arm", "arm-linux-gnueabi", "ld-linux.so.3"},
		{"arm", "arm-linux-gnueabihf", "ld-linux-armhf.so.3"},
	} {
		if spec.arch != runtime.GOARCH {
			continue
		}
		dirs := []string{filepath.Join(programRoot, "lib", spec.abi), filepath.Join(programRoot, "usr/lib", spec.abi)}
		if runtime.GOARCH == "arm" {
			dirs = append(dirs, filepath.Join(programRoot, "usr", spec.abi, "lib"))
		} else {
			dirs = append(dirs, filepath.Join(programRoot, "lib64"))
		}
		dirs = append(dirs, filepath.Join(programRoot, "lib"), filepath.Join(programRoot, "usr/lib"))
		for _, dir := range dirs {
			loader := filepath.Join(dir, spec.loader)
			if info, err := os.Lstat(loader); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				argv := []string{"--library-path", strings.Join(dirs, ":"), filepath.Join(programRoot, name)}
				return exec.CommandContext(ctx, loader, append(argv, args...)...), nil
			}
		}
	}
	return nil, errors.New("bundled glibc loader not found")
}

// v1 changes to argv[0]'s parent before parsing -f. Keep its loader and
// executable paths intact, but keep default preference discovery in the probe.
func isolateOriginProbe(command *exec.Cmd, probeDir string) {
	command.Dir = probeDir
	argv := []string{command.Args[0], "--argv0", filepath.Join(probeDir, "subconverter")}
	command.Args = append(argv, command.Args[1:]...)
}

func runProgram(command *exec.Cmd) (int, error) {
	if err := os.Chdir(command.Dir); err != nil {
		return 1, err
	}
	// Keep the service PID and signal delivery across both dispatchers.
	return 1, syscall.Exec(command.Path, command.Args, command.Environ())
}
