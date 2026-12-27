package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The v1 installer temporarily makes its staging package the installation.
// Its retained original directory is the only authoritative data directory.
// Direct upgrades from an external updater do not need that exchange.
type adoption struct {
	Schema  int       `json:"schema"`
	Root    string    `json:"root"`
	Old     buildInfo `json:"old"`
	New     buildInfo `json:"new"`
	Restore bool      `json:"restore_directory"`
	Files   string    `json:"files,omitempty"`
}

func (u *updater) adoptionFile() string { return filepath.Join(u.stateDir, "adoption.json") }

func (u *updater) adoptionPending() (bool, error) {
	file, err := os.Lstat(u.adoptionFile())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !file.Mode().IsRegular() || file.Size() > maxStateFileSize {
		return false, errors.New("invalid portable adoption metadata")
	}
	return true, nil
}

func (u *updater) readAdoption() (adoption, error) {
	var a adoption
	if err := readJSONFile(u.adoptionFile(), maxStateFileSize, &a); err != nil {
		return a, err
	}
	if a.Schema != stateSchema || a.Root != u.root || !flatRelease(a.Old) ||
		flatRelease(a.New) || validateBuildInfo(a.Old) != nil || validateBuildInfo(a.New) != nil {
		return a, errors.New("portable adoption identity mismatch")
	}
	if a.Files == "" {
		if !a.Restore {
			return a, errors.New("incomplete direct portable adoption")
		}
	} else if !strings.HasPrefix(a.Files, "adoption-files-") || filepath.Base(a.Files) != a.Files || !filepath.IsLocal(a.Files) {
		return a, errors.New("invalid portable adoption workspace")
	}
	return a, nil
}

// The v1 pre-install validation has no pending transaction next to the
// candidate. Record the second probe only, without touching either data tree.
func recordLegacyAdoption(root string) (bool, error) {
	state := root + ".update"
	if err := realDirectory(state); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	pending := filepath.Join(state, "pending.json")
	lock := filepath.Join(state, "update.lock")
	for _, path := range []string{pending, lock} {
		file, err := os.Lstat(path)
		if path == pending && errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil || !file.Mode().IsRegular() || file.Size() > maxStateFileSize {
			return false, fmt.Errorf("invalid v1 transaction metadata at %s", path)
		}
	}
	owner, err := os.ReadFile(lock)
	if err != nil {
		return false, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(owner)))
	if err != nil || pid <= 0 || !processAlive(pid) {
		return false, errors.New("no live v1 installer owns this transaction")
	}
	if pid != os.Getpid() && (pid != os.Getppid() || os.Getenv("SUBCONVERTER_UPDATE_VALIDATION") != "1" ||
		os.Getenv("SUBCONVERTER_RUNTIME_STATE_FILE") != filepath.Join(state, fmt.Sprintf("validation-runtime-%d.json", pid))) {
		return false, errors.New("portable adoption does not belong to the validating installer")
	}
	var tx pendingTransaction
	if err := readJSONFile(pending, maxStateFileSize, &tx); err != nil {
		return false, err
	}
	if tx.Schema != stateSchema || tx.Root != root || !isFirstHopBuild(tx.Old) || flatRelease(tx.New) {
		return false, errors.New("unexpected legacy portable transaction")
	}
	u := updater{root: root, stateDir: state}
	from, err := u.transactionLocation(tx)
	if err != nil {
		return false, err
	}
	// The old updater may have completed the final rename before losing
	// power, leaving pending.json and the old tree in rollback/.
	if err := realDirectory(filepath.Dir(from)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if _, err := os.Lstat(from); errors.Is(err, os.ErrNotExist) {
		from = u.rollbackRoot()
	}
	if err := realDirectory(filepath.Dir(from)); err != nil {
		return false, err
	}
	if !adoptionRootIs(from, tx.Old) || !adoptionRootIs(root, tx.New) {
		return false, errors.New("legacy portable exchange has not completed")
	}
	if !adoptionRootIs(filepath.Join(root, bundledRuntime), tx.New) {
		return false, errors.New("missing packaged program for v1 adoption")
	}
	if err := validateProgram(filepath.Join(root, bundledRuntime), tx.New); err != nil {
		return false, err
	}
	if _, err := os.Lstat(filepath.Join(from, platformFile("sce-origin"))); !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("the original installation already contains the reserved sce-origin path")
	}
	if err := checkLegacyLaunchers(from); err != nil {
		return false, fmt.Errorf("cannot install stable launchers: %w", err)
	}
	a := adoption{Schema: stateSchema, Root: root, Old: tx.Old, New: tx.New, Restore: true}
	if present, err := u.adoptionPending(); err != nil {
		return false, err
	} else if present {
		prior, err := u.readAdoption()
		if err != nil || !prior.Restore || prior.Files != "" {
			return false, errors.New("another portable adoption is in progress")
		}
		if prior == a {
			return true, nil
		}
	}
	return true, writeJSONAtomic(u.adoptionFile(), a, 0o600)
}

func adoptionRootIs(path string, build buildInfo) bool {
	if err := realDirectory(path); err != nil {
		return false
	}
	file, err := os.Lstat(filepath.Join(path, "BUILD-INFO.json"))
	if err != nil || !file.Mode().IsRegular() {
		return false
	}
	got, err := readBuildInfo(path)
	return err == nil && got == build
}

func (u *updater) bootstrapLegacy(packageRoot string, old buildInfo, next buildInfo) error {
	if pending, err := u.adoptionPending(); err != nil {
		return err
	} else if pending {
		return errors.New("recover the pending portable adoption first")
	}
	if !flatRelease(old) || flatRelease(next) ||
		!adoptionRootIs(u.root, old) || !adoptionRootIs(packageRoot, next) {
		return errors.New("unexpected direct portable adoption identity")
	}
	a := adoption{Schema: stateSchema, Root: u.root, Old: old, New: next}
	if err := u.stageBootstrap(&a, packageRoot, u.root); err != nil {
		return err
	}
	_, err := u.finishAdoption()
	return err
}

func (u *updater) clearAdoption() error {
	if err := os.Remove(u.adoptionFile()); err != nil {
		return err
	}
	return syncDirectory(u.stateDir)
}

// The caller holds the update lock. Never let the program read the temporary
// v1 copy of preferences, caches or statistics, even during crash recovery.
func (u *updater) finishAdoption() (bool, error) {
	if pending, err := u.adoptionPending(); err != nil || !pending {
		return false, err
	}
	if _, err := os.Lstat(filepath.Join(u.stateDir, "pending.json")); !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("finish the v1 portable transaction before adopting its data directory")
	}
	a, err := u.readAdoption()
	if err != nil {
		return false, err
	}
	next := programRef{Kind: "version", Build: a.New}
	if a.Files == "" {
		if adoptionRootIs(u.root, a.Old) {
			// The v1 validator failed after recording the probe and rolled
			// back. No launcher installation was started.
			return false, u.clearAdoption()
		}
		if err := realDirectory(filepath.Dir(u.rollbackRoot())); err != nil {
			return false, err
		}
		if !adoptionRootIs(u.root, a.New) || !adoptionRootIs(u.rollbackRoot(), a.Old) {
			return false, errors.New("missing authenticated v1 rollback tree")
		}
		if _, err := os.Lstat(filepath.Join(u.root, bundledRuntime)); !errors.Is(err, os.ErrNotExist) {
			if _, err := u.publishProgram(u.root, a.New); err != nil {
				return false, err
			}
		} else if _, err := u.programPath(next); err != nil {
			return false, err
		}
		if err := u.stageBootstrap(&a, u.root, u.rollbackRoot()); err != nil {
			return false, err
		}
	}
	if _, err := u.programPath(next); err != nil {
		return false, err
	}
	work := filepath.Join(u.stateDir, a.Files)
	if err := realDirectory(work); err != nil {
		return false, err
	}
	if a.Restore {
		if err := u.restoreAdoption(a, work); err != nil {
			return false, err
		}
	} else if err := installBootstrap(work, u.root, a.Old); err != nil {
		return false, err
	}
	if err := u.selectPrograms(next, programRef{Kind: "origin", Build: a.Old}); err != nil {
		return false, err
	}
	return true, u.clearAdoption()
}
