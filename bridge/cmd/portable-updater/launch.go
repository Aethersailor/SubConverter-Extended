package main

import (
	"context"
	"os"
	"path/filepath"
)

// The launcher never changes the meaning of CLI arguments. In particular,
// relative -f, --log and generator paths start in the original installation.
func launchProgram(dataRoot, programRoot string, args []string) (int, error) {
	dataRoot, err := filepath.Abs(dataRoot)
	if err != nil {
		return 1, err
	}
	programRoot, err = filepath.Abs(programRoot)
	if err != nil {
		return 1, err
	}
	command, err := programCommand(context.Background(), programRoot, dataRoot == programRoot, args...)
	if err != nil {
		return 1, err
	}
	command.Dir = dataRoot
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	command.Env = append(command.Environ(),
		"SUBCONVERTER_PORTABLE_DATA_ROOT="+dataRoot,
		"SUBCONVERTER_PORTABLE_PROGRAM_ROOT="+programRoot,
	)
	return runProgram(command)
}
