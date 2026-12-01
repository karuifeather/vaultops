package networkpolicy

import (
	"context"
	"crypto/sha256"
	"errors"
)

// Restore ensures the exact recorded policy exists before a managed proxy
// starts after boot. It refuses changed plans or tables and never flushes rules.
func Restore(ctx context.Context, p Policy, directory string, exec Executor) error {
	if err := privateDirectory(directory); err != nil {
		return err
	}
	state, err := readRecord(statePath(directory, p))
	if err != nil {
		return err
	}
	rules := []byte(p.Rules())
	if state.Table != p.Table || state.Digest != sha256.Sum256(rules) || len(state.Snapshot) == 0 {
		return errors.New("policy state is pending or does not match the requested plan")
	}
	exists, err := tableExists(ctx, p.Table, exec)
	if err != nil {
		return err
	}
	if exists {
		if err := Verify(ctx, p, directory, exec); err != nil {
			return err
		}
	} else {
		if _, err := exec(ctx, rules, "nft", "-c", "-f", "-"); err != nil {
			return errors.New("nft boot policy validation failed")
		}
		if _, err := exec(ctx, rules, "nft", "-f", "-"); err != nil {
			return errors.New("nft boot policy transaction failed or outcome unknown")
		}
		observed, err := observe(ctx, p, exec)
		if err != nil || string(observed) != string(state.Snapshot) {
			return errors.New("restored policy differs from its recorded rules; proxy startup blocked")
		}
	}
	if err := ApplyScopedTable(ctx, p.RemoteRules(false), exec); err != nil {
		return err
	}
	return ApplyScopedTable(ctx, p.BackupRules(false), exec)
}
