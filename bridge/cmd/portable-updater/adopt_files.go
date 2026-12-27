package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// The updater goes first so a partial installation can resume directly
// from the existing update script. The user-facing executable goes last.
func bootstrapFiles() []string {
	if runtime.GOOS == "windows" {
		return []string{"subconverter-update.exe", "update.ps1", "update.bat", "start.ps1", "start.bat", "subconverter.exe"}
	}
	return []string{"subconverter-update", "update.sh", "start.sh", "subconverter"}
}

// v1 can be operated without the convenience shell/batch launchers. A
// missing optional launcher may be installed but an unrelated file that
// appears at the same name during the handoff must never be overwritten.
func optionalLauncher(name string) bool {
	return name != platformFile("subconverter") && name != platformFile("subconverter-update")
}

func checkLegacyLaunchers(root string) error {
	for _, name := range bootstrapFiles() {
		if _, err := bootstrapDigest(filepath.Join(root, name)); err != nil {
			if optionalLauncher(name) && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
	}
	return nil
}

func bootstrapInput(path string) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, nil, fmt.Errorf("expected nonempty regular program file %q", path)
	}
	input, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	opened, err := input.Stat()
	if err != nil || !os.SameFile(info, opened) {
		input.Close()
		return nil, nil, fmt.Errorf("program file changed while opening %q", path)
	}
	return input, info, nil
}

func bootstrapDigest(path string) (string, error) {
	input, info, err := bootstrapInput(path)
	if err != nil {
		return "", err
	}
	defer input.Close()
	sum := sha256.New()
	n, err := io.Copy(sum, input)
	if err != nil || n != info.Size() {
		return "", fmt.Errorf("cannot verify program file %q", path)
	}
	return string(sum.Sum(nil)), nil
}

// Replace only one of the fixed launcher names. The temporary and final
// file are on the same filesystem, and the original remains available
// until the replacement is durable and has passed the digest check.
func copyBootstrap(src, dest string, exclusive bool) error {
	input, info, err := bootstrapInput(src)
	if err != nil {
		return err
	}
	defer input.Close()
	dir := filepath.Dir(dest)
	output, err := os.CreateTemp(dir, ".bootstrap-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(output, sum), input)
	if err == nil && n != info.Size() {
		err = fmt.Errorf("program size changed at %q", src)
	}
	if err == nil {
		err = output.Chmod(info.Mode().Perm() & 0o755)
	}
	if err == nil {
		err = output.Sync()
	}
	if err = errors.Join(err, output.Close()); err != nil {
		return err
	}
	if got, err := bootstrapDigest(output.Name()); err != nil || got != string(sum.Sum(nil)) {
		return fmt.Errorf("cannot verify replacement program %q", dest)
	}
	if exclusive {
		err = placeOriginal(output.Name(), dest)
	} else {
		err = os.Rename(output.Name(), dest)
	}
	if err != nil {
		return err
	}
	return syncDirectory(dir)
}

// The fixed program files are saved outside both roots. A retry after an
// abrupt exit must not depend on a download or the staging directory.
func (u *updater) stageBootstrap(a *adoption, packageRoot, target string) error {
	origin := filepath.Join(target, platformFile("sce-origin"))
	if _, err := os.Lstat(origin); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reserved original executable path is occupied: %s", origin)
	}
	work, err := os.MkdirTemp(u.stateDir, "adoption-files-")
	if err != nil {
		return err
	}
	for folder, source := range map[string]string{"original": target, "bootstrap": packageRoot} {
		dir := filepath.Join(work, folder)
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		for _, name := range bootstrapFiles() {
			if folder == "original" && optionalLauncher(name) && adoptionPathMissing(filepath.Join(source, name)) {
				continue
			}
			if err := copyBootstrap(filepath.Join(source, name), filepath.Join(dir, name), false); err != nil {
				return err
			}
		}
	}
	if err := syncDirectory(work); err != nil {
		return err
	}
	a.Files = filepath.Base(work)
	return writeJSONAtomic(u.adoptionFile(), *a, 0o600)
}

func installBootstrap(work, target string, old buildInfo) error {
	if !adoptionRootIs(target, old) {
		return errors.New("v1 installation changed during adoption")
	}
	original, bootstrap := filepath.Join(work, "original"), filepath.Join(work, "bootstrap")
	for _, dir := range []string{original, bootstrap} {
		if err := realDirectory(dir); err != nil {
			return err
		}
	}
	saved := filepath.Join(target, platformFile("sce-origin"))
	binary := filepath.Join(original, platformFile("subconverter"))
	digest, err := bootstrapDigest(binary)
	if err != nil {
		return err
	}
	if got, err := bootstrapDigest(saved); errors.Is(err, os.ErrNotExist) {
		if err := copyBootstrap(binary, saved, true); err != nil {
			return err
		}
	} else if err != nil || got != digest {
		return fmt.Errorf("refusing to overwrite existing original executable %q", saved)
	}
	for _, name := range bootstrapFiles() {
		dest := filepath.Join(target, name)
		source := filepath.Join(bootstrap, name)
		current, err := bootstrapDigest(dest)
		if errors.Is(err, os.ErrNotExist) && optionalLauncher(name) && adoptionPathMissing(filepath.Join(original, name)) {
			if err := copyBootstrap(source, dest, true); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		replacement, err := bootstrapDigest(source)
		if err != nil {
			return err
		}
		if current == replacement {
			continue
		}
		prior, err := bootstrapDigest(filepath.Join(original, name))
		if err != nil || current != prior {
			return fmt.Errorf("program file changed during adoption: %s", dest)
		}
		if err := copyBootstrap(source, dest, false); err != nil {
			return err
		}
	}
	return nil
}
