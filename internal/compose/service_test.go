package compose

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartStopAndMissingObservePaths(t *testing.T) {
	root := t.TempDir()
	if err := Start(context.Background(), root, func(context.Context, ...string) ([]byte, error) { return nil, nil }); err == nil {
		t.Fatal("Start succeeded without compose.yaml")
	}
	if err := os.WriteFile(filepath.Join(root, ComposeFile), []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "state"), 0700); err != nil {
		t.Fatal(err)
	}

	var calls []string
	runner := func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return nil, nil
	}
	if err := Start(context.Background(), root, runner); err != nil {
		t.Fatal(err)
	}
	if err := Stop(context.Background(), root, runner); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "up -d vault proxy") || !strings.Contains(calls[1], "stop proxy vault") {
		t.Fatalf("unexpected compose calls: %v", calls)
	}

	failRunner := func(context.Context, ...string) ([]byte, error) { return nil, errors.New("boom") }
	if err := Start(context.Background(), root, failRunner); err == nil {
		t.Fatal("Start ignored runner error")
	}
	if err := Stop(context.Background(), root, failRunner); err == nil {
		t.Fatal("Stop ignored runner error")
	}
	if err := Remediate(context.Background(), root, VaultService, runner); err != nil {
		t.Fatalf("Remediate failed: %v", err)
	}

	obs, err := Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa",
		func(context.Context, ...string) ([]byte, error) { return []byte(""), nil })
	if err != nil || obs.Data != "missing" || obs.CA != "missing" || obs.Listener != "unknown" {
		t.Fatalf("unexpected empty observation: %+v (%v)", obs, err)
	}
	if _, err := Observe(context.Background(), "relative", netip.MustParseAddr("192.168.7.10"), "home.home.arpa", runner); err == nil {
		t.Fatal("Observe accepted relative root")
	}
	if _, err := Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa", failRunner); err == nil {
		t.Fatal("Observe ignored runner failure")
	}
}

func TestTunnelAndPostgresServiceControls(t *testing.T) {
	root := t.TempDir()
	composeBody := "name: \"home\"\nservices:\n  vault:\n    image: x\n  db:\n    image: y\n  proxy:\n    image: z\n  origin:\n    image: z\n  tunnel:\n    image: w\n"
	if err := os.WriteFile(filepath.Join(root, ComposeFile), []byte(composeBody), 0600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	runner := func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		calls = append(calls, cmd)
		if strings.Contains(cmd, "ps -a --format json") {
			return []byte(`[{"Service":"tunnel","State":"running"},{"Service":"db","State":"running","Publishers":[{"PublishedPort":5432}]}]`), nil
		}
		return nil, nil
	}
	ctx := context.Background()
	if err := Start(ctx, root, runner); err != nil || !strings.Contains(calls[0], "up -d db vault proxy origin") {
		t.Fatalf("Start with db failed: calls=%v err=%v", calls, err)
	}
	if err := Stop(ctx, root, runner); err != nil || !strings.Contains(calls[1], "stop tunnel origin proxy vault db") {
		t.Fatalf("Stop with db+tunnel failed: calls=%v err=%v", calls, err)
	}
	if err := StartTunnel(ctx, root, runner); err != nil {
		t.Fatal(err)
	}
	running, err := TunnelRunning(ctx, root, runner)
	if err != nil || !running {
		t.Fatalf("TunnelRunning = %v, %v", running, err)
	}
	if err := StopTunnel(ctx, root, runner); err != nil {
		t.Fatal(err)
	}
	obs, err := Observe(ctx, root, netip.MustParseAddr("192.168.7.10"), "vault.example.com", runner)
	if err != nil || obs.Listener != "unsafe" {
		t.Fatalf("Observe failed to flag published db port as unsafe: %+v (%v)", obs, err)
	}
	// OriginService allows only private non-LAN port 8444->8444/tcp; wildcard or extra port is unsafe.
	for _, spec := range []struct {
		json string
		want string
	}{
		{`[{"Service":"proxy","State":"running","Publishers":[{"URL":"192.168.7.10","TargetPort":8443,"PublishedPort":443,"Protocol":"tcp"}]},{"Service":"origin","State":"running","Publishers":[{"URL":"10.80.1.129","TargetPort":8444,"PublishedPort":8444,"Protocol":"tcp"}]}]`, "verified"},
		{`[{"Service":"proxy","State":"running","Publishers":[{"URL":"192.168.7.10","TargetPort":8443,"PublishedPort":443,"Protocol":"tcp"}]},{"Service":"origin","State":"running","Publishers":[{"URL":"0.0.0.0","TargetPort":8444,"PublishedPort":8444,"Protocol":"tcp"}]}]`, "unsafe"},
		{`[{"Service":"proxy","State":"running","Publishers":[{"URL":"192.168.7.10","TargetPort":8443,"PublishedPort":443,"Protocol":"tcp"}]},{"Service":"origin","State":"running","Publishers":[{"URL":"10.80.1.129","TargetPort":8444,"PublishedPort":8444,"Protocol":"tcp"},{"URL":"10.80.1.129","TargetPort":8445,"PublishedPort":8445,"Protocol":"tcp"}]}]`, "unsafe"},
	} {
		o, err := Observe(ctx, root, netip.MustParseAddr("192.168.7.10"), "vault.example.com",
			func(context.Context, ...string) ([]byte, error) { return []byte(spec.json), nil })
		if err != nil || o.Listener != spec.want {
			t.Fatalf("Observe(%s) = %q (%v), want %q", spec.json, o.Listener, err, spec.want)
		}
	}
}
