package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/networking"
	"vaultops.local/foundation/internal/networkpolicy"
	"vaultops.local/foundation/internal/preflight"
)

type planRecord struct {
	ConfigDigest   [32]byte           `json:"configDigest"`
	DockerVersion  string             `json:"dockerVersion"`
	ComposeVersion string             `json:"composeVersion"`
	Policy         networkpolicy.Spec `json:"policy"`
}

func configDigest(c config.Config) ([32]byte, error) {
	return c.Digest()
}

func buildPlan(ctx context.Context, path string, c config.Config, run preflight.Runner) (planRecord, networkpolicy.Policy, preflight.HostFacts, error) {
	var record planRecord
	var policy networkpolicy.Policy
	facts, err := preflight.InspectHost(ctx, path, run)
	if err != nil {
		return record, policy, facts, err
	}
	occupied, err := preflight.Networks(ctx, run)
	if err != nil {
		return record, policy, facts, err
	}
	requested := ""
	if c.Networking.PrivateCIDR != nil {
		requested = *c.Networking.PrivateCIDR
	}
	private, err := networking.Choose(occupied, requested)
	if err != nil {
		return record, policy, facts, err
	}
	if c.Networking.LANAddress == nil {
		return record, policy, facts, errors.New("set networking.lanAddress to an address on the intended active LAN interface")
	}
	listener := netip.MustParseAddr(*c.Networking.LANAddress)
	lan, err := preflight.FindLAN(ctx, run, listener)
	if err != nil {
		return record, policy, facts, err
	}
	spec := networkpolicy.Spec{
		Name:            c.Metadata.Name,
		Private:         private,
		LAN:             lan.Prefix,
		LANAddress:      lan.Address,
		LANDevice:       lan.Interface,
		HasRemote:       c.HasRemoteProvider(),
		HasBackupEgress: c.Backup != nil && c.Backup.Remote != nil,
	}
	policy, err = networkpolicy.New(spec)
	if err != nil {
		return record, policy, facts, err
	}
	digest, err := configDigest(c)
	if err != nil {
		return record, policy, facts, err
	}
	record = planRecord{ConfigDigest: digest, DockerVersion: facts.DockerVersion,
		ComposeVersion: facts.ComposeVersion, Policy: spec}
	return record, policy, facts, nil
}

func writePlanFile(path string, record planRecord) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("plan path must be canonical and absolute")
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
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
	return file.Close()
}

func readPlanFile(path string) (planRecord, error) {
	var record planRecord
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return record, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		return record, errors.New("plan file is unsafe")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return record, errors.New("plan file has wrong owner")
	}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return record, errors.New("plan file is invalid")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return record, errors.New("plan file has trailing data")
	}
	if _, err := networkpolicy.New(record.Policy); err != nil {
		return record, err
	}
	return record, nil
}
