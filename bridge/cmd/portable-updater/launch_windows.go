package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func programCommand(ctx context.Context, programRoot string, origin bool, args ...string) (*exec.Cmd, error) {
	name := "subconverter.exe"
	if origin {
		name = "sce-origin.exe"
	}
	return exec.CommandContext(ctx, filepath.Join(programRoot, name), args...), nil
}

// v1 discovers default preferences relative to argv[0] before parsing -f.
// Keep Cmd.Path pointing at the original executable so its DLLs still load.
func isolateOriginProbe(command *exec.Cmd, probeDir string) {
	command.Dir = probeDir
	command.Args[0] = filepath.Join(probeDir, "subconverter.exe")
}

// v1.16.1 stops its validation probe by terminating the launcher process.
// Join the job before spawning so even a forced stop cannot orphan a child
// holding the validation pipes or the program files open.
func bindProgramLifetime() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, windows.CurrentProcess())
	}
	if err != nil {
		windows.CloseHandle(job)
	}
	// On success this non-inheritable handle must remain open until Windows
	// closes it on process exit. Closing it here would kill the launcher too.
	return err
}

func runProgram(command *exec.Cmd) (int, error) {
	if err := bindProgramLifetime(); err != nil {
		return 1, fmt.Errorf("bind portable service to its launcher: %w", err)
	}
	// Windows sends Ctrl+C to both processes. Let C++ finish its regular
	// shutdown and return its exit code instead of exiting the parent first.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	err := command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}
