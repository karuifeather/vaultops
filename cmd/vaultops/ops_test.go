package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
)

func setupObservedRoot(t *testing.T, phase string) (string, *applyFixture) {
	t.Helper()
	configPath, planPath, root, images, f := setupApply(t)
	deps := applyDeps{run: f.run, nft: f.nft, boot: func(context.Context, string, string) error { return nil }}
	if err := applyWith(context.Background(), configPath, planPath, root, images, deps); err != nil {
		t.Fatal(err)
	}
	if phase != "applied" {
		rec, err := deployment.Read(root)
		if err != nil {
			t.Fatal(err)
		}
		rec.Phase = phase
		if err := deployment.Write(root, rec); err != nil {
			t.Fatal(err)
		}
	}
	return root, f
}

func healthyObservation() compose.Observation {
	return compose.Observation{
		Services: map[string]compose.ServiceState{
			compose.VaultService: {Name: compose.VaultService, State: "running", Health: "healthy"},
			compose.ProxyService: {Name: compose.ProxyService, State: "running"},
		},
		Data: "present", CA: "present", Listener: "verified", HTTPS: "verified", DNS: "verified",
	}
}

func TestStatusAndDoctorReporting(t *testing.T) {
	root, f := setupObservedRoot(t, "applied")
	obs := healthyObservation()
	backupStatus := "verified encrypted snapshot; restore not verified"
	deps := obsDeps{
		nft: f.nft,
		observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return obs, nil
		},
		run: f.run,
		remediate: func(context.Context, string, string, compose.Runner) error {
			return nil
		},
		backup: func(string) (string, error) { return backupStatus, nil },
	}

	var out bytes.Buffer
	if code := runObservationWith([]string{"--root", root}, &out, false, deps); code != 0 {
		t.Fatalf("status returned %d: %s", code, out.String())
	}
	for _, want := range []string{"Deployment home: applied", "policy: verified", "HTTPS: verified", "end-to-end restore: unverified", "hardware HA: unsupported"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output missing %q: %s", want, out.String())
		}
	}

	out.Reset()
	if code := runObservationWith([]string{"--root", root}, &out, true, deps); code != 0 {
		t.Fatalf("healthy doctor returned %d: %s", code, out.String())
	}

	for _, degraded := range []string{
		"unknown",
		"stale verified snapshot; restore not verified",
		"verified snapshot; retention failed",
		"verified snapshot; retention pending",
	} {
		backupStatus = degraded
		out.Reset()
		if code := runObservationWith([]string{"--root", root}, &out, true, deps); code != 1 {
			t.Fatalf("doctor returned 0 with degraded backup %q", degraded)
		}
	}

	backupStatus = "verified encrypted snapshot; restore not verified"
	f.policy = false
	out.Reset()
	if code := runObservationWith([]string{"--root", root}, &out, true, deps); code != 1 || !strings.Contains(out.String(), "policy: unsafe or unknown") {
		t.Fatalf("doctor did not fail on missing policy: code=%d out=%s", code, out.String())
	}
}

func TestDoctorRepairBoundedAndRefusesUnsafeState(t *testing.T) {
	root, f := setupObservedRoot(t, "pending")
	obs := healthyObservation()
	obs.Services[compose.VaultService] = compose.ServiceState{Name: compose.VaultService, State: "running", Health: "unhealthy"}
	restarted := []string{}
	deps := obsDeps{
		nft: f.nft,
		observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return obs, nil
		},
		run: f.run,
		remediate: func(_ context.Context, _ string, service string, _ compose.Runner) error {
			restarted = append(restarted, service)
			return nil
		},
		backup: func(string) (string, error) { return "verified encrypted snapshot; restore not verified", nil },
	}

	var out bytes.Buffer
	if code := runObservationWith([]string{"--root", root, "--repair"}, &out, true, deps); code != 1 || !strings.Contains(out.String(), "repair refused") || len(restarted) != 0 {
		t.Fatalf("repair ran on pending deployment: code=%d out=%s restarted=%v", code, out.String(), restarted)
	}

	root, f = setupObservedRoot(t, "applied")
	deps.nft = f.nft
	out.Reset()
	if code := runObservationWith([]string{"--root", root, "--repair"}, &out, true, deps); code != 1 || !strings.Contains(out.String(), "repair attempted for vault") || len(restarted) != 1 || restarted[0] != compose.VaultService {
		t.Fatalf("unexpected repair result: code=%d out=%s restarted=%v", code, out.String(), restarted)
	}

	obs = healthyObservation()
	obs.HTTPS = "failed"
	out.Reset()
	if code := runObservationWith([]string{"--root", root, "--repair"}, &out, true, deps); code != 1 || !strings.Contains(out.String(), "repair attempted for proxy") || len(restarted) != 2 || restarted[1] != compose.ProxyService {
		t.Fatalf("unexpected proxy repair result: code=%d out=%s restarted=%v", code, out.String(), restarted)
	}

	obs.HTTPS = "verified"
	out.Reset()
	if code := runObservationWith([]string{"--root", root, "--repair"}, &out, true, deps); code != 1 || !strings.Contains(out.String(), "repair skipped") || len(restarted) != 2 {
		t.Fatalf("unexpected skip result: code=%d out=%s restarted=%v", code, out.String(), restarted)
	}
}

func TestStatusAndDoctorJSON(t *testing.T) {
	root, f := setupObservedRoot(t, "applied")
	obs := healthyObservation()
	backupStatus := "verified encrypted snapshot; restore not verified"
	deps := obsDeps{
		nft: f.nft,
		observe: func(context.Context, string, netip.Addr, string, compose.Runner) (compose.Observation, error) {
			return obs, nil
		},
		run:    f.run,
		backup: func(string) (string, error) { return backupStatus, nil },
	}

	var out, errBuf bytes.Buffer
	code := runObservationStreams([]string{"--root", root, "--json"}, streams{out: &out, err: &errBuf}, true, deps)
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("healthy doctor --json -> code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	var rep statusReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out.String())
	}
	if !rep.Healthy || rep.Deployment != "home" || rep.EndToEndRestore != "unverified" || rep.HardwareHA != "unsupported" {
		t.Fatalf("unexpected statusReport: %+v", rep)
	}

	out.Reset()
	errBuf.Reset()
	f.policy = false
	code = runObservationStreams([]string{"--root", root, "--json"}, streams{out: &out, err: &errBuf}, true, deps)
	if code != 1 || errBuf.Len() != 0 {
		t.Fatalf("degraded doctor --json -> code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Healthy || rep.Policy != "unsafe or unknown" {
		t.Fatalf("unexpected degraded report: %+v (%v)", rep, err)
	}
}
