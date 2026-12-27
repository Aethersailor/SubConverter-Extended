package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Both references are committed in one rename. Paths are derived locally,
// never taken from a release manifest or from a user preference.
type programRef struct {
	Kind  string    `json:"kind"`
	Build buildInfo `json:"build"`
}
type selection struct {
	Schema   int        `json:"schema"`
	Active   programRef `json:"active"`
	Previous programRef `json:"previous"`
}

const bundledRuntime = "SCE-RUNTIME"

// Releases through v1.16.1 predate the program store. Never treat a
// missing or damaged runtime from a newer package as an old installation.
func flatRelease(info buildInfo) bool {
	order, err := compareVersions(info.Version, "v1.16.1")
	return err == nil && order <= 0 && strings.HasPrefix(info.Version, "v1.")
}

// Both release lines use the same on-disk protocol. Early v2 development
// packages used the same directory structure without an explicit marker.
func checkLayout(dir string, info buildInfo) error {
	path := filepath.Join(dir, "PORTABLE-LAYOUT")
	file, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && (strings.HasPrefix(info.Version, "v2.") || info.Version == "dev") {
		return nil
	}
	if err != nil || !file.Mode().IsRegular() || file.Size() > 16 {
		return errors.New("invalid portable runtime layout marker")
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(data)) != "1" {
		return errors.New("unsupported portable runtime layout")
	}
	return nil
}

// A release identity includes both fields. Package-only builds may use
// the same source revision to exercise two successive stable versions.
func programDirectory(info buildInfo) string {
	return info.Version + "-" + info.Revision
}

func platformFile(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

func realDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("expected real program directory %q", path)
	}
	return nil
}

func (u *updater) loadPrograms() (selection, error) {
	var s selection
	path := filepath.Join(u.stateDir, "active.json")
	file, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		// An unpacked installation has no transaction state yet.
		info, err := readIdentity(u.root, true)
		if err != nil {
			return s, err
		}
		kind := "embedded"
		if flatRelease(info) {
			kind = "origin"
		}
		return selection{Schema: stateSchema, Active: programRef{Kind: kind, Build: info}}, nil
	}
	if err != nil || !file.Mode().IsRegular() {
		return s, errors.New("invalid portable program selection")
	}
	if err = readJSONFile(path, maxStateFileSize, &s); err != nil {
		return s, err
	}
	if s.Schema != stateSchema || !validRef(s.Active) || !validRef(s.Previous) || s.Active == s.Previous {
		return s, errors.New("invalid portable program references")
	}
	return s, nil
}

func validRef(p programRef) bool {
	return (p.Kind == "version" || p.Kind == "embedded" || p.Kind == "origin") && validateIdentity(p.Build, p.Kind == "embedded") == nil
}

func (u *updater) programPath(p programRef) (string, error) {
	if !validRef(p) {
		return "", errors.New("invalid portable program identity")
	}
	var path string
	switch p.Kind {
	case "origin":
		path = u.root
	case "embedded":
		path = filepath.Join(u.root, bundledRuntime)
	case "version":
		store := filepath.Join(u.stateDir, "versions")
		if err := realDirectory(store); err != nil {
			return "", err
		}
		path = filepath.Join(store, programDirectory(p.Build))
	}
	if err := realDirectory(path); err != nil {
		return "", err
	}
	info, err := readIdentity(path, p.Kind == "embedded")
	if err != nil || info != p.Build {
		return "", fmt.Errorf("selected program identity changed at %s", path)
	}
	if p.Kind == "origin" {
		if isFirstHopBuild(p.Build) || !adoptionPathMissing(filepath.Join(path, platformFile("sce-origin"))) {
			if err := checkExecutable(path, "sce-origin"); err != nil {
				return "", err
			}
		}
	} else if err := validateProgram(path, p.Build); err != nil {
		return "", err
	}
	return path, nil
}

func checkExecutable(dir, name string) error {
	file, err := os.Lstat(filepath.Join(dir, platformFile(name)))
	if err != nil || !file.Mode().IsRegular() || file.Size() == 0 ||
		(runtime.GOOS != "windows" && file.Mode().Perm()&0o111 == 0) {
		return fmt.Errorf("invalid portable executable: %s", name)
	}
	return nil
}

func (u *updater) selectPrograms(active, previous programRef) error {
	if active == previous || !validRef(previous) {
		return errors.New("invalid portable rollback target")
	}
	// Updating the version store cannot repair a missing stable entry point.
	if err := checkExecutable(u.root, "subconverter"); err != nil {
		return err
	}
	if _, err := u.programPath(active); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(u.stateDir, "active.json"), selection{Schema: stateSchema, Active: active, Previous: previous}, 0o600)
}

// On a retry the exact release may already be installed. Never reuse an
// existing program merely because its BUILD-INFO matches a downloaded one.
func sameProgramTree(from, to string) error {
	if err := realDirectory(to); err != nil {
		return err
	}
	hashes := func(dir string) (map[string][32]byte, error) {
		files := make(map[string][32]byte)
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("unexpected program entry %q", path)
			}
			relative, err := filepath.Rel(dir, path)
			if err != nil {
				return err
			}
			input, err := os.Open(path)
			if err != nil {
				return err
			}
			defer input.Close()
			h := sha256.New()
			if _, err = io.Copy(h, input); err != nil {
				return err
			}
			files[relative] = [32]byte(h.Sum(nil))
			return nil
		})
		return files, err
	}
	a, err := hashes(from)
	if err != nil {
		return err
	}
	b, err := hashes(to)
	if err != nil {
		return err
	}
	if len(a) != len(b) {
		return errors.New("existing runtime has different files")
	}
	for name, hash := range a {
		if other, ok := b[name]; !ok || other != hash {
			return fmt.Errorf("existing runtime differs at %q", name)
		}
	}
	return nil
}

func (u *updater) publishProgram(packageRoot string, info buildInfo) (string, error) {
	if err := validateBuildInfo(info); err != nil {
		return "", err
	}
	from := filepath.Join(packageRoot, bundledRuntime)
	if flatRelease(info) {
		from = packageRoot
	}
	if err := realDirectory(from); err != nil {
		return "", err
	}
	if got, err := readBuildInfo(from); err != nil || got != info {
		return "", errors.New("bundled program and release identities differ")
	}
	if err := validateProgram(from, info); err != nil {
		return "", err
	}
	store := filepath.Join(u.stateDir, "versions")
	if err := os.Mkdir(store, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := realDirectory(store); err != nil {
		return "", err
	}
	dest := filepath.Join(store, programDirectory(info))
	if _, err := os.Lstat(dest); err == nil {
		if err := sameProgramTree(from, dest); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	} else {
		if err := os.Rename(from, dest); err != nil {
			return "", err
		}
		if err := syncExchangeParents(from, dest); err != nil {
			return "", err
		}
	}
	if err := syncDirectory(u.stateDir); err != nil {
		return "", err
	}
	return dest, nil
}

func validateProgram(path string, info buildInfo) error {
	if flatRelease(info) {
		return validateCandidateLayout(path)
	}
	if err := checkLayout(path, info); err != nil {
		return err
	}
	for _, name := range []string{"subconverter", "subconverter-update"} {
		if err := checkExecutable(path, name); err != nil {
			return err
		}
	}
	for _, name := range []string{"BASE-RESOURCES.json", "BASE-V1.16.1.json", "base/pref.example.toml"} {
		file, err := os.Lstat(filepath.Join(path, filepath.FromSlash(name)))
		if err != nil || !file.Mode().IsRegular() || file.Size() == 0 {
			return fmt.Errorf("missing bundled program file: %s", name)
		}
	}
	return nil
}

func (u *updater) currentBuildInfo(root string) (buildInfo, error) {
	if root != u.root {
		return readBuildInfo(root)
	}
	s, err := u.loadPrograms()
	if err != nil {
		return buildInfo{}, err
	}
	return s.Active.Build, nil
}
