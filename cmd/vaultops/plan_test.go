package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanPreviewsOwnedPolicyWithoutMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	config := `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"networking":{"lanAddress":"192.168.40.10"}}`
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	responses := map[string]string{
		"docker version --format {{.Server.Version}}": "29.9.0",
		"docker compose version --short":              "5.6.0",
		"ip -j route show table all":                  `[{"dst":"192.168.40.0/24"}]`,
		"ip -j -6 route show table all":               `[]`,
		"ip -j address show": `[{"ifname":"eno1","flags":["UP"],` +
			`"addr_info":[{"local":"192.168.40.10","prefixlen":24}]}]`,
		"docker network ls -q": "",
	}
	runner := func(_ context.Context, args ...string) ([]byte, error) {
		response, ok := responses[strings.Join(args, " ")]
		if !ok {
			return nil, errors.New("unexpected or mutating command")
		}
		return []byte(response), nil
	}
	var output bytes.Buffer
	if code := runPlanWithRunner([]string{"--config", path}, &output, runner); code != 0 {
		t.Fatalf("plan returned %d, output %q", code, output.String())
	}
	for _, want := range []string{
		"Owned bridges:", "10.80.0.0/24", "10.80.1.0/24",
		"LAN HTTPS: 192.168.40.10:443 on eno1",
		"add table inet vaultops_", "ct original ip daddr 192.168.40.10",
		"Plan ready;",
	} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("plan omitted %q", want)
		}
	}
}
