package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// Only the pinned first-hop release has this verified CLI contract. Its
// generator checks every requested section before writing or uploading.
// Splitting "," yields an empty section name, which the INI reader never
// stores. Thus the old application completes preference and runtime setup
// but cannot select an artifact, enter the HTTP loop or tick scheduled jobs.
func validateFirstHopPreferences(root, pref string) error {
	if pref == "" {
		pref = filepath.Join(root, "base", "pref.toml")
		if runtime.GOOS == "windows" {
			for _, name := range portablePreferenceNames {
				candidate := filepath.Join(root, "base", name)
				if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
					pref = candidate
					break
				}
			}
		}
	} else if !filepath.IsAbs(pref) {
		pref = filepath.Join(root, pref)
	}
	if info, err := os.Stat(pref); err != nil || !info.Mode().IsRegular() {
		return errors.New("cannot read the active v1.16.1 preference file")
	}
	file, err := os.Open(pref)
	if err != nil {
		return fmt.Errorf("open active v1.16.1 preference file: %w", err)
	}
	if err := file.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	command, err := firstHopCommand(ctx, root)
	if err != nil {
		return err
	}
	command.Args = append(command.Args, "-f", pref, "-cfw", "-g", "--artifact", ",")
	command.Dir = root
	command.Env = append(os.Environ(), "SUBCONVERTER_STATISTICS_ENABLED=false", "SUBCONVERTER_UPDATE_VALIDATION=1")
	err = command.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		// -3: empty selector, -2: malformed generate.ini, -1: empty or
		// missing generate.ini. All three occur after successful readConf.
		// A bad preference file or rejected resource budget instead returns 1.
		code := int32(exit.ExitCode())
		if runtime.GOOS != "windows" {
			code -= 256
		}
		if code >= -3 && code <= -1 {
			return nil
		}
	}
	if err == nil {
		return errors.New("unexpected v1.16.1 generator success during preference validation")
	}
	return fmt.Errorf("v1.16.1 preference validation failed: %w", err)
}
