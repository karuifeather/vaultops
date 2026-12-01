package networkpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Executor runs nft with the supplied transaction on stdin, without a shell.
type Executor func(context.Context, []byte, ...string) ([]byte, error)

type record struct {
	Table    string          `json:"table"`
	Digest   [32]byte        `json:"digest"`
	Snapshot json.RawMessage `json:"snapshot,omitempty"`
}

func statePath(directory string, p Policy) string {
	return filepath.Join(directory, p.Table+".json")
}

func privateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || owner.Uid != uint32(os.Geteuid()) {
		return errors.New("policy state directory must be an owned, private directory")
	}
	return nil
}

// Install writes a pending recovery marker before atomically adding an owned
// table. An interrupted install remains blocked for manual reconciliation.
func Install(ctx context.Context, p Policy, directory string, exec Executor) error {
	if err := privateDirectory(directory); err != nil {
		return err
	}
	path := statePath(directory, p)
	if _, err := os.Lstat(path); err == nil {
		return errors.New("policy state already exists; inspect drift before retry")
	} else if !os.IsNotExist(err) {
		return err
	}
	exists, err := tableExists(ctx, p.Table, exec)
	if err != nil {
		return err
	}
	if exists {
		return errors.New("owned table name already exists without matching state")
	}
	rules := []byte(p.Rules())
	pending := record{Table: p.Table, Digest: sha256.Sum256(rules)}
	if err := createRecord(path, pending); err != nil {
		return err
	}
	if _, err := exec(ctx, rules, "nft", "-c", "-f", "-"); err != nil {
		return errors.New("nft policy validation failed; pending state retained")
	}
	if _, err := exec(ctx, rules, "nft", "-f", "-"); err != nil {
		return errors.New("nft policy transaction failed or outcome unknown; pending state retained")
	}
	snapshot, err := observe(ctx, p, exec)
	if err != nil {
		return fmt.Errorf("policy installed but verification failed; pending state retained: %w", err)
	}
	pending.Snapshot = snapshot
	if err := replaceRecord(path, pending); err != nil {
		return errors.New("policy installed but state persistence failed; pending state retained")
	}
	return nil
}

// Verify reports unsafe if the owned table, rule expressions or state differs.
func Verify(ctx context.Context, p Policy, directory string, exec Executor) error {
	if err := privateDirectory(directory); err != nil {
		return err
	}
	current, err := readRecord(statePath(directory, p))
	if err != nil {
		return err
	}
	if current.Table != p.Table || current.Digest != sha256.Sum256([]byte(p.Rules())) || len(current.Snapshot) == 0 {
		return errors.New("policy state is pending or does not match the requested plan")
	}
	observed, err := observe(ctx, p, exec)
	if err != nil {
		return err
	}
	if string(observed) != string(current.Snapshot) {
		return errors.New("owned nftables policy has drifted")
	}
	return nil
}

// Rollback deletes only this table after the caller proves all owned
// workloads are stopped. A drifted table is never silently removed.
func Rollback(ctx context.Context, p Policy, directory string, exec Executor, empty func(context.Context) error) error {
	if empty == nil {
		return errors.New("owned workload emptiness check is required")
	}
	if err := empty(ctx); err != nil {
		return err
	}
	if err := Verify(ctx, p, directory, exec); err != nil {
		return err
	}
	transaction := []byte("delete table inet " + p.Table + "\n")
	if _, err := exec(ctx, transaction, "nft", "-f", "-"); err != nil {
		return errors.New("owned policy removal failed or outcome unknown")
	}
	return os.Remove(statePath(directory, p))
}

func tableExists(ctx context.Context, name string, exec Executor) (bool, error) {
	output, err := exec(ctx, nil, "nft", "-j", "list", "tables")
	if err != nil {
		return false, errors.New("cannot inspect nftables tables")
	}
	var result struct {
		Items []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		return false, errors.New("nftables table inventory is invalid")
	}
	for _, item := range result.Items {
		var table struct{ Family, Name string }
		if raw, ok := item["table"]; ok {
			if err := json.Unmarshal(raw, &table); err != nil {
				return false, errors.New("nftables table inventory is invalid")
			}
			if table.Family == "inet" && table.Name == name {
				return true, nil
			}
		}
	}
	return false, nil
}

func observe(ctx context.Context, p Policy, exec Executor) (json.RawMessage, error) {
	output, err := exec(ctx, nil, "nft", "-j", "-a", "list", "table", "inet", p.Table)
	if err != nil {
		return nil, errors.New("owned nftables table is absent or unreadable")
	}
	var document map[string]any
	if err := json.Unmarshal(output, &document); err != nil {
		return nil, errors.New("owned nftables table output is invalid")
	}
	items, ok := document["nftables"].([]any)
	if !ok {
		return nil, errors.New("owned nftables table output is incomplete")
	}
	marker := "vaultops:" + p.Spec.Name + ":v1"
	chains, rules, tables := 0, 0, 0
	chainRules := map[string]int{"forward": 0, "input": 0, "output": 0}
	for _, entry := range items {
		object, ok := entry.(map[string]any)
		if !ok {
			return nil, errors.New("owned nftables table output is invalid")
		}
		delete(object, "metainfo")
		for kind, value := range object {
			item, ok := value.(map[string]any)
			if !ok || item["family"] != "inet" || (kind != "table" && item["table"] != p.Table) {
				return nil, errors.New("owned nftables table contains an unexpected object")
			}
			delete(item, "handle")
			switch kind {
			case "table":
				if item["name"] != p.Table {
					return nil, errors.New("owned nftables table identity changed")
				}
				tables++
			case "chain":
				name, ok := item["name"].(string)
				if !ok || item["hook"] != name || item["type"] != "filter" || item["policy"] != "accept" {
					return nil, errors.New("owned nftables chain boundary changed")
				}
				priority := float64(0)
				if name == "forward" {
					priority = -150
				}
				if _, ok := chainRules[name]; !ok || item["prio"] != priority {
					return nil, errors.New("owned nftables chain priority changed")
				}
				chains++
			case "rule":
				if item["comment"] != marker {
					return nil, errors.New("owned nftables rule marker changed")
				}
				name, ok := item["chain"].(string)
				if !ok {
					return nil, errors.New("owned nftables rule chain is invalid")
				}
				if _, ok := chainRules[name]; !ok {
					return nil, errors.New("owned nftables rule chain is unexpected")
				}
				chainRules[name]++
				rules++
			default:
				return nil, errors.New("owned nftables table contains an unexpected object")
			}
		}
	}
	if tables != 1 || chains != 3 || rules != 12 ||
		chainRules["forward"] != 6 || chainRules["input"] != 3 || chainRules["output"] != 3 {
		return nil, errors.New("owned nftables policy has missing or extra objects")
	}
	return json.Marshal(document)
}

func createRecord(path string, value record) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func replaceRecord(path string, value record) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func readRecord(path string) (record, error) {
	var value record
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return value, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		return value, errors.New("policy state file is unsafe")
	}
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&value); err != nil {
		return value, errors.New("policy state file is invalid")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return value, errors.New("policy state file contains trailing data")
	}
	return value, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
