package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Called before any preference discovery, including a direct invocation of
// the portable executable. An ordinary launch needs no write to the store.
func runPortable(root string, args []string) (int, error) {
	u := updater{root: root, stateDir: root + ".update"}
	if os.Getenv("SUBCONVERTER_UPDATE_VALIDATION") == "1" {
		// Only the old installer invokes the external launcher for its probes.
		// Its first probe runs under staging and the second after the v1 swap.
		if _, err := recordLegacyAdoption(root); err != nil {
			return 1, err
		}
		staging := filepath.Join(filepath.Dir(os.Getenv("SUBCONVERTER_RUNTIME_STATE_FILE")), "staging")
		if err := realDirectory(staging); err != nil {
			return 1, err
		}
		scratch, err := os.MkdirTemp(staging, "probe-")
		if err != nil {
			return 1, err
		}
		// On Linux the launcher execs the program. The parent owns staging and
		// removes the entire probe workspace when validation ends.
		defer os.RemoveAll(scratch)
		pref, err := probePreferences(scratch)
		if err != nil {
			return 1, err
		}
		if err := os.Setenv("PREF_PATH", pref); err != nil {
			return 1, err
		}
		return launchProgram(scratch, filepath.Join(root, bundledRuntime), []string{"-f", pref})
	}
	if err := realDirectory(u.stateDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 1, err
	}
	// A v1 crash between directory exchange and validation leaves only
	// pending.json. Never launch against the temporary copy of user data.
	if _, err := os.Lstat(filepath.Join(u.stateDir, "pending.json")); err == nil {
		return 1, errors.New("interrupted v1 update: run the portable updater with recover before starting")
	} else if !errors.Is(err, os.ErrNotExist) {
		return 1, err
	}
	if pending, err := u.adoptionPending(); err != nil {
		return 1, err
	} else if pending {
		worker, err := newUpdater(root)
		if err != nil {
			return 1, err
		}
		if err = worker.completeHandoff(false); err != nil {
			return 1, err
		}
	}
	s, err := u.loadPrograms()
	if err != nil {
		return 1, err
	}
	path, err := u.programPath(s.Active)
	if err != nil {
		return 1, err
	}
	if len(args) > 0 && args[0] == "--portable-start" {
		pref, err := resolvePreference(root, path)
		if err != nil {
			return 1, err
		}
		args = append([]string{"-f", pref}, args[1:]...)
	}
	return launchProgram(root, path, args)
}

func (u *updater) completeHandoff(recovering bool) error {
	pending, err := u.adoptionPending()
	if err != nil || !pending {
		return err
	}
	if _, err = os.Lstat(u.pending); err == nil {
		if recovering {
			return nil
		}
		return errors.New("an interrupted legacy update needs recovery before startup")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, err = u.withLock(func() (int, error) { _, err := u.finishAdoption(); return 0, err })
	return err
}

// Keep the entry point stable but use the selected program's updater. The
// explicit --root entry point always uses the operator's external tool.
func (u *updater) forwardUpdate(executable string, args []string) (int, bool, error) {
	s, err := u.loadPrograms()
	if err != nil || s.Active.Kind != "version" {
		return 0, false, nil
	}
	dir, err := u.programPath(s.Active)
	if err != nil {
		return 0, false, nil
	} // a broken selected version may need rollback
	target := filepath.Join(dir, platformFile("subconverter-update"))
	if executable == target {
		return 0, false, nil
	}
	src, e1 := os.Stat(executable)
	dst, e2 := os.Lstat(target)
	if e1 != nil || e2 != nil || !dst.Mode().IsRegular() || os.SameFile(src, dst) {
		return 0, false, nil
	}
	command := exec.Command(target, args...)
	command.Env = append(os.Environ(), "SUBCONVERTER_PORTABLE_ROOT="+u.root)
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err = command.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), true, nil
		}
		return 1, true, fmt.Errorf("start selected updater: %w", err)
	}
	return 0, true, nil
}
