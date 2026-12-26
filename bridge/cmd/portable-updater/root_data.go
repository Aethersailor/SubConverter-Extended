package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Both portable packages have a fixed program layout. Keep every other
// root entry in place, including dotfiles and user-defined directories.
// Never import launchers, binaries or library search directories as data.
func programEntry(name string, directory bool) bool {
	if runtime.GOOS == "windows" {
		name = strings.TrimRight(strings.ToLower(name), " .")
	}
	switch name {
	case dataKey("BUILD-INFO.json"), dataKey("BASE-RESOURCES.json"), dataKey("UPDATE-README.txt"):
		return true
	}
	if runtime.GOOS == "windows" {
		switch name {
		case "start.ps1", "update.ps1", "start.bat", "update.bat", "readme-windows.txt":
			return true
		}
		if directory {
			return strings.HasSuffix(name, ".exe.local")
		}
		switch filepath.Ext(name) {
		case ".exe", ".dll", ".com", ".sys", ".ocx", ".drv":
			return true
		}
		return strings.HasSuffix(name, ".exe.local") || strings.HasSuffix(name, ".exe.manifest")
	}
	switch name {
	case "subconverter", "subconverter-update", "start.sh", "update.sh",
		"bin", "sbin", "lib", "lib64", "usr", "etc":
		return true
	}
	return !directory && (strings.HasSuffix(name, ".so") || strings.Contains(name, ".so."))
}

func dataKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}

func rootResource(name string) bool {
	first, _, _ := strings.Cut(filepath.ToSlash(name), "/")
	switch dataKey(first) {
	case "base", "stats":
		return false
	}
	return true
}

// Use both trees on rollback to catch deletions. A fresh package may
// contain new resources that were absent in the previous version.
func (data *mutableTree) mirrorChildren(name string) error {
	entries := make(map[string]string)
	for _, tree := range []*os.Root{data.source, data.target} {
		if tree == data.target && !data.rollback && rootResource(name) {
			continue
		}
		dir, err := tree.Open(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		names, err := dir.Readdirnames(-1)
		dir.Close()
		if err != nil {
			return err
		}
		for _, entry := range names {
			if !filepath.IsLocal(entry) {
				return fmt.Errorf("invalid portable data name %q", entry)
			}
			if name == "." {
				info, err := tree.Lstat(entry)
				if err != nil {
					return err
				}
				if programEntry(entry, info.IsDir()) || !rootResource(entry) {
					continue
				}
			}
			key := dataKey(entry)
			if prior, ok := entries[key]; !ok {
				entries[key] = entry
			} else if prior != entry {
				// Windows also supports case-sensitive directories. Do not
				// silently discard either file when two names really differ.
				a, errA := tree.Lstat(filepath.Join(name, prior))
				b, errB := tree.Lstat(filepath.Join(name, entry))
				if errA != nil || errB != nil || !os.SameFile(a, b) {
					return fmt.Errorf("ambiguous portable filenames %q and %q", prior, entry)
				}
			}
		}
	}
	for _, entry := range entries {
		if err := data.mirror(filepath.Join(name, entry)); err != nil {
			return err
		}
	}
	return nil
}
