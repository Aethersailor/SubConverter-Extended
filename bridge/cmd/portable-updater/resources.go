package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func isFirstHopBuild(build buildInfo) bool {
	return build.Version == "v1.16.1" && build.Revision == "cc86ec5413c78220c5fc42ed395f056519cb66cf"
}

// Only a real service start may create a missing preference. The updater
// and its probes never call this code. Preserve the two platforms' v1
// selection order and resolve relative PREF_PATH against the stable root.
func resolvePreference(root, program string) (string, error) {
	target := os.Getenv("PREF_PATH")
	if target == "" {
		target = filepath.Join("base", "pref.toml")
		if runtime.GOOS == "windows" {
			names := []string{"pref.toml", "pref.yml", "pref.ini"}
			for _, name := range names {
				path := filepath.Join(root, "base", name)
				if file, err := os.Stat(path); err == nil && file.Mode().IsRegular() {
					return path, nil
				}
			}
			for _, name := range names {
				if _, err := os.Stat(filepath.Join(root, "base", "pref.example"+filepath.Ext(name))); err == nil {
					target = filepath.Join("base", name)
					break
				}
			}
		}
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(root, target)
	}
	if _, err := os.Stat(target); err == nil {
		return target, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	ext := strings.ToLower(filepath.Ext(target))
	switch ext {
	case ".yaml", ".yml":
		ext = ".yml"
	case ".ini":
	default:
		ext = ".toml"
	}
	name := "pref.example" + ext
	local := filepath.Join(root, "base", name)
	source := local
	// Honor an edited example. The pinned v1 inventory records LF content
	// even for the Windows package shipped with CRLF.
	if root != program {
		inventory := filepath.Join(root, "BASE-RESOURCES.json")
		original, err := readIdentity(root, true)
		if err != nil {
			return "", err
		}
		legacy := isFirstHopBuild(original)
		if legacy {
			inventory = filepath.Join(program, "BASE-V1.16.1.json")
		}
		var digests map[string]string
		if err = readJSONFile(inventory, maxStateFileSize, &digests); err != nil {
			return "", err
		}
		if info, err := os.Lstat(local); err == nil && info.Mode().IsRegular() && info.Size() <= maxStateFileSize {
			data, err := os.ReadFile(local)
			if err != nil {
				return "", err
			}
			if legacy {
				data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
			}
			if digestBytes(data) == digests[name] {
				source = filepath.Join(program, "base", name)
			}
		}
	}
	in, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	if err = os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", err
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		_ = os.Remove(target)
		return "", err
	}
	return target, nil
}
