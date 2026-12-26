package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// A rollback target already contains a previous generation of each data
// directory. Merging into it can resurrect a removed profile or mix newer
// and older statistics checkpoints. Build exact copies while neither the
// installer nor its validation process is serving traffic.
func (u *updater) preservePortableData(from string, old buildInfo, to string, next buildInfo, backup func(string, []byte) error) error {
	source, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenRoot(to)
	if err != nil {
		return err
	}
	defer target.Close()

	data := mutableTree{updater: u, source: source, target: target, rollback: backup != nil}
	paths := []string{"base/pref.toml", "base/pref.yml", "base/pref.yaml", "base/pref.ini", "stats"}
	addWorkingFiles := func(dir string) {
		for _, name := range []string{"generate.ini", "gistconf.ini", "profiles", "cache", "stats"} {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	addWorkingFiles("base")
	var localPreference string
	if configured := os.Getenv("PREF_PATH"); configured != "" {
		// PREF_PATH refers to the installed tree, even if a v1 updater has
		// already moved that tree to staging or rollback.
		root := u.root
		if !filepath.IsAbs(configured) {
			configured = filepath.Join(root, configured)
		}
		if !pathWithin(root, configured) {
			if info, err := os.Stat(configured); err != nil || !info.Mode().IsRegular() {
				return errors.New("external PREF_PATH must refer to an existing file")
			}
		} else {
			name, err := filepath.Rel(root, configured)
			if err != nil {
				return err
			}
			// The service resolves relative resources beside the preference.
			localPreference = name
			dir := filepath.Dir(name)
			first, _, directory := strings.Cut(filepath.ToSlash(name), "/")
			if name == "." || programEntry(first, directory) {
				return fmt.Errorf("PREF_PATH must not use a program path: %q", name)
			}
			switch dataKey(first) {
			case "base":
				relative := dataKey(filepath.ToSlash(dir))
				if _, nested, ok := strings.Cut(relative, "/"); ok {
					// Other custom files below base/ follow the factory inventory.
					child, _, _ := strings.Cut(nested, "/")
					switch child {
					case "cache", "profiles", "stats":
					default:
						data.privateDir = dir
						addWorkingFiles(dir)
					}
				}
			case "stats":
				// Already covered by the top-level statistics tree.
			default:
				if dir != "." {
					data.privateDir = dir
				}
			}
		}
	}

	// v1 on Windows creates a missing preference in the new installation
	// before starting the validation process. Only retain its exact sample.
	if runtime.GOOS == "windows" && to == u.root {
		if os.Getenv("PREF_PATH") == "" {
			localPreference = filepath.Join("base", "pref.toml")
			for _, name := range portablePreferenceNames {
				if _, err := source.Lstat(filepath.Join("base", name)); !errors.Is(err, os.ErrNotExist) {
					localPreference = ""
					break
				}
			}
		}
		if localPreference != "" {
			if _, err := source.Lstat(localPreference); errors.Is(err, os.ErrNotExist) {
				pref, err := readResource(target, localPreference)
				example, sampleErr := readResource(target, preferenceExample(localPreference))
				if err == nil && sampleErr == nil && bytes.Equal(pref, example) {
					data.generated = localPreference
				}
			}
		}
	}
	managed := make(map[string]bool)
	if relative, ok := strings.CutPrefix(strings.ToLower(filepath.ToSlash(data.generated)), "base/"); ok {
		managed[relative] = true
	}
	for _, path := range paths {
		key := dataKey(filepath.ToSlash(path))
		if relative, inside := strings.CutPrefix(key, "base/"); inside {
			managed[relative] = true
		}
	}
	if err := preserveLocalResources(from, old, to, next, managed, backup); err != nil {
		return fmt.Errorf("preserve portable resources: %w", err)
	}
	for _, path := range paths {
		path = filepath.FromSlash(path)
		parent := filepath.Dir(path)
		if parent != "." {
			for _, tree := range []*os.Root{source, target} {
				dir := ""
				for _, part := range strings.Split(parent, string(filepath.Separator)) {
					dir = filepath.Join(dir, part)
					info, err := tree.Lstat(dir)
					if tree == source && errors.Is(err, os.ErrNotExist) && data.generated != "" && pathWithin(dir, data.generated) {
						break
					}
					if tree == target && errors.Is(err, os.ErrNotExist) {
						err = tree.Mkdir(dir, 0o700)
						if err == nil {
							continue
						}
					}
					if err != nil || !info.IsDir() {
						return fmt.Errorf("expected a real portable data directory: %q", dir)
					}
				}
			}
		}
		if err := data.mirror(path); err != nil {
			return fmt.Errorf("preserve mutable data %q: %w", path, err)
		}
	}
	return data.mirrorChildren(".")
}

func preferenceExample(name string) string {
	extension := strings.ToLower(filepath.Ext(name))
	switch extension {
	case ".yaml", ".yml":
		extension = ".yml"
	case ".ini":
	default:
		extension = ".toml"
	}
	return filepath.Join("base", "pref.example"+extension)
}

type mutableTree struct {
	updater                      *updater
	source, target               *os.Root
	privateDir, saved, generated string
	rollback                     bool
}

func (data *mutableTree) mirror(name string) error {
	source, target := data.source, data.target
	src, err := source.Lstat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dst, err := target.Lstat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if rootResource(name) || data.privateDir != "" && pathWithin(data.privateDir, name) {
		if src != nil && src.Mode()&os.ModeSymlink != 0 || dst != nil && dst.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing link in portable user resources: %q", name)
		}
	}
	if src == nil && (dst == nil || strings.EqualFold(name, data.generated)) {
		return nil
	}
	if src != nil && dst != nil && src.Mode().Type() != dst.Mode().Type() {
		return fmt.Errorf("different portable data types at %q", name)
	}
	if (src != nil && src.IsDir()) || (dst != nil && dst.IsDir()) {
		if dst == nil {
			if err := target.Mkdir(name, 0o700); err != nil {
				return err
			}
		}
		if err := data.mirrorChildren(name); err != nil {
			return err
		}
		if src == nil && (data.generated == "" || !pathWithin(name, data.generated)) {
			return target.Remove(name) // empty directory only
		}
		return nil
	}
	if src == nil {
		// Keep the previous contents outside the active tree. A deleted
		// file must not become active when moving back to an older version.
		if err := data.backup(name, dst); err != nil {
			return err
		}
		return target.Remove(name)
	}
	if src.Mode()&os.ModeSymlink != 0 {
		link, err := source.Readlink(name)
		if err != nil {
			return err
		}
		if dst != nil {
			old, err := target.Readlink(name)
			if err != nil || old != link {
				return fmt.Errorf("conflicting portable link %q", name)
			}
			return nil
		}
		return target.Symlink(link, name)
	}
	if dst != nil && src.Size() == dst.Size() && src.Mode().IsRegular() {
		checkpoint, err := data.validateFile(name, src)
		if err != nil {
			return err
		}
		same, err := sameMutableFile(source, target, name, src.Size())
		if err != nil {
			return err
		}
		if same {
			if src.ModTime().Equal(dst.ModTime()) {
				reuse, err := reusableMutableFile(source, name, src, dst, checkpoint)
				if err != nil || reuse {
					return err
				}
			}
			// Re-create the file, never change a possibly hard-linked inode.
			dst = nil
		}
	}
	if dst != nil {
		if !data.rollback && rootResource(name) {
			return fmt.Errorf("portable resource conflicts with a packaged file: %q", name)
		}
		if err := data.backup(name, dst); err != nil {
			return err
		}
	}
	return data.copyFile(source, target, name, src)
}

// When a volume does not support the transaction link, recheck the copy
// in place. In particular, never allocate another identical large slot.
func reusableMutableFile(source *os.Root, name string, src, dst os.FileInfo, checkpoint bool) (bool, error) {
	mode := portableDataMode(name, src)
	if checkpoint || (rootResource(name) && src.Mode()&0o100 != 0) {
		file, err := source.Open(name)
		if err != nil {
			return false, err
		}
		defer file.Close()
		if checkpoint && !validCheckpointEnvelope(file, src.Size()) {
			return false, fmt.Errorf("invalid large statistics checkpoint %q", name)
		}
		if rootResource(name) && src.Mode()&0o100 != 0 && ownedScript(file, src) {
			mode |= 0o100
		}
	}
	return runtime.GOOS == "windows" || dst.Mode().Perm() == mode, nil
}

func sameMutableFile(source, target *os.Root, name string, size int64) (bool, error) {
	digest := func(tree *os.Root) (string, error) {
		in, err := tree.Open(name)
		if err != nil {
			return "", err
		}
		defer in.Close()
		sum := sha256.New()
		n, err := io.Copy(sum, io.LimitReader(in, size+1))
		if err != nil || n != size {
			return "", fmt.Errorf("cannot compare portable file %q", name)
		}
		return string(sum.Sum(nil)), nil
	}
	left, err := digest(source)
	if err != nil {
		return false, err
	}
	right, err := digest(target)
	return left == right, err
}

func (data *mutableTree) backup(name string, info os.FileInfo) error {
	u, target := data.updater, data.target
	if data.saved == "" {
		dir, err := os.MkdirTemp(u.stateDir, "previous-resources-")
		if err != nil {
			return err
		}
		data.saved = dir
		u.logf("retaining earlier portable data in %s", data.saved)
		fmt.Fprintf(os.Stderr, "Retaining earlier portable data in %s\n", data.saved)
	}
	dir, err := os.OpenRoot(data.saved)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	if err := data.copyFile(target, dir, name, info); err != nil {
		return err
	}
	if same, err := sameMutableFile(target, dir, name, info.Size()); err != nil || !same {
		return fmt.Errorf("cannot verify portable data backup of %q", name)
	}
	for parent := filepath.Dir(filepath.Join(data.saved, name)); ; parent = filepath.Dir(parent) {
		if err := syncDirectory(parent); err != nil || parent == u.stateDir {
			return err
		}
	}
}

// Regular root resources are streamed through a size-bounded reader. Keep
// the existing limits for managed state and check large statistics envelopes.
func (data *mutableTree) validateFile(name string, info os.FileInfo) (checkEnvelope bool, err error) {
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() == math.MaxInt64 {
		return false, fmt.Errorf("unsupported portable data file %q", name)
	}
	if info.Size() <= maxMutableFileSize {
		return false, nil
	}
	if data.checkpointPath(name) {
		if info.Size() > maxCheckpointSize {
			return false, fmt.Errorf("statistics checkpoint exceeds the size limit: %q", name)
		}
		return true, nil
	}
	if !rootResource(name) {
		return false, fmt.Errorf("unsupported portable data size at %q", name)
	}
	return false, nil
}

func portableDataMode(name string, src os.FileInfo) os.FileMode {
	if rootResource(name) {
		return src.Mode().Perm() & 0o600
	}
	return 0o600
}

func (data *mutableTree) copyFile(source, target *os.Root, name string, src os.FileInfo) error {
	checkpoint, err := data.validateFile(name, src)
	if err != nil {
		return err
	}
	in, err := source.Open(name)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := filepath.Join(filepath.Dir(name), ".mutable-"+rand.Text())
	out, err := target.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, portableDataMode(name, src))
	if err != nil {
		return err
	}
	defer target.Remove(tmp)
	n, err := io.Copy(out, io.LimitReader(in, src.Size()+1))
	if err == nil {
		current, statErr := in.Stat()
		if statErr != nil || !os.SameFile(src, current) || n != src.Size() || !current.ModTime().Equal(src.ModTime()) {
			err = fmt.Errorf("portable data changed during migration at %q", name)
		}
	}
	if err == nil && checkpoint && !validCheckpointEnvelope(out, n) {
		err = fmt.Errorf("invalid large statistics checkpoint %q", name)
	}
	if err == nil && rootResource(name) && src.Mode()&0o100 != 0 && ownedScript(in, src) {
		err = out.Chmod(src.Mode().Perm() & 0o700)
	}
	// Disk cache freshness uses the original mtime, not the install date.
	if err == nil {
		err = target.Chtimes(tmp, src.ModTime(), src.ModTime())
	}
	if err == nil {
		err = out.Sync()
	}
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	if err := target.Rename(tmp, name); err != nil {
		return err
	}
	return syncDirectory(filepath.Join(target.Name(), filepath.Dir(name)))
}

// Match statistics_v2.cpp. A fully populated checkpoint can exceed the usual
// 32 MiB file budget. Extend it only for a verified checkpoint in stats/.
const maxCheckpointSize = (128 << 20) + 44

func (data *mutableTree) checkpointPath(name string) bool {
	dir := dataKey(filepath.Dir(name))
	if dir != "stats" && dir != filepath.Join("base", "stats") && dir != dataKey(filepath.Join(data.privateDir, "stats")) {
		return false
	}
	switch dataKey(filepath.Base(name)) {
	case "statistics-v2-a.bin", "statistics-v2-b.bin":
		return true
	}
	return false
}

func validCheckpointEnvelope(file *os.File, size int64) bool {
	var header [36]byte
	var trailer [8]byte
	le := binary.LittleEndian
	if _, err := file.ReadAt(header[:], 0); err != nil ||
		string(header[:8]) != "SCSTAT2C" || le.Uint32(header[8:]) != 2 ||
		le.Uint64(header[12:]) == 0 || le.Uint64(header[28:]) != uint64(size-44) {
		return false
	}
	if _, err := file.ReadAt(trailer[:], size-8); err != nil {
		return false
	}
	sum := uint64(1469598103934665603)
	content := io.NewSectionReader(file, 0, size-8)
	var buf [32 << 10]byte
	for {
		n, err := content.Read(buf[:])
		for _, b := range buf[:n] {
			sum = (sum ^ uint64(b)) * 1099511628211
		}
		if err != nil {
			return err == io.EOF && sum == le.Uint64(trailer[:])
		}
	}
}
