package main

import (
	"errors"
	"os"
	"path/filepath"
)

func adoptionPathMissing(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// v1 already moved all user data out of the installation. Restore the
// original directory itself. The temporary v2 shell and any copies v1
// placed there are retained as one private directory, never enumerated.
func (u *updater) restoreAdoption(a adoption, work string) error {
	held := u.rollbackRoot()
	if err := realDirectory(filepath.Dir(held)); err != nil {
		return err
	}
	retained := filepath.Join(work, "retained")
	temporary := held + ".exchange-old"
	prepared := false
	if adoptionRootIs(u.root, a.New) && adoptionRootIs(held, a.Old) && adoptionPathMissing(retained) && adoptionPathMissing(temporary) {
		if err := installBootstrap(work, held, a.Old); err != nil {
			return err
		}
		prepared = true
		if err := u.swapAdoption(a, retained); err != nil {
			return err
		}
	}
	// Windows retains the shell first. The Linux rename fallback instead
	// places it in .exchange-old until the third rename is complete.
	if adoptionPathMissing(u.root) && adoptionRootIs(held, a.Old) &&
		((adoptionRootIs(retained, a.New) && adoptionPathMissing(temporary)) ||
			(adoptionRootIs(temporary, a.New) && adoptionPathMissing(retained))) {
		if err := os.Rename(held, u.root); err != nil {
			return err
		}
		if err := syncExchangeParents(held, u.root); err != nil {
			return err
		}
	}
	if !adoptionRootIs(u.root, a.Old) {
		return errors.New("cannot restore the authoritative v1 directory")
	}
	if !prepared {
		if err := installBootstrap(work, u.root, a.Old); err != nil {
			return err
		}
	}
	if adoptionPathMissing(retained) {
		var shell string
		switch {
		case adoptionRootIs(held, a.New) && adoptionPathMissing(temporary):
			shell = held
		case adoptionRootIs(temporary, a.New) && adoptionPathMissing(held):
			shell = temporary
		default:
			return errors.New("ambiguous interrupted portable adoption")
		}
		if err := os.Rename(shell, retained); err != nil {
			return err
		}
		if err := syncExchangeParents(shell, retained); err != nil {
			return err
		}
	}
	if !adoptionRootIs(retained, a.New) || !adoptionPathMissing(held) || !adoptionPathMissing(temporary) {
		return errors.New("unexpected retained portable installation")
	}
	return nil
}
