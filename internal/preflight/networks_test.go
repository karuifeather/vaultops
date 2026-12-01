package preflight

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestNetworksCombinesHostAndRuntimeRanges(t *testing.T) {
	responses := map[string]string{
		"ip -j route show table all":    `[{"dst":"default"},{"dst":"0.0.0.0/0"},{"dst":"192.168.1.0/24"}]`,
		"ip -j -6 route show table all": `[{"dst":"::/0"},{"dst":"fd00::/64"}]`,
		"ip -j address show":            `[{"addr_info":[{"local":"10.0.0.4","prefixlen":24}]}]`,
		"docker network ls -q":          "aaaaaaaaaaaa\nbbbbbbbbbbbb\n",
		"docker network inspect aaaaaaaaaaaa bbbbbbbbbbbb": `[{"Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.20.0.0/16"}]}},` +
			`{"Driver":"host","IPAM":{"Config":[]}}]`,
	}
	run := func(_ context.Context, args ...string) ([]byte, error) {
		value, ok := responses[strings.Join(args, " ")]
		if !ok {
			return nil, errors.New("unexpected command")
		}
		return []byte(value), nil
	}
	got, err := Networks(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.0.0.0/24", "172.20.0.0/16", "192.168.1.0/24", "fd00::/64"} {
		if !slices.Contains(got, netip.MustParsePrefix(want)) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
}

func TestNetworksRefusesUnknownSources(t *testing.T) {
	for _, broken := range []string{
		"ip -j route show table all", "ip -j -6 route show table all",
		"ip -j address show", "docker network ls -q", "docker network inspect aaaaaaaaaaaa",
	} {
		t.Run(broken, func(t *testing.T) {
			run := func(_ context.Context, args ...string) ([]byte, error) {
				command := strings.Join(args, " ")
				if command == broken {
					return nil, errors.New("blocked")
				}
				switch command {
				case "docker network ls -q":
					return []byte("aaaaaaaaaaaa\n"), nil
				case "docker network inspect aaaaaaaaaaaa":
					return []byte(`[{"Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.20.0.0/16"}]}}]`), nil
				default:
					return []byte("[]"), nil
				}
			}
			if _, err := Networks(context.Background(), run); err == nil {
				t.Fatal("unknown network source accepted")
			}
		})
	}
}

func TestRejectInvalidDockerNetworkIdentifier(t *testing.T) {
	if validDockerID("--help") || validDockerID("aaaaaaaaaaa") || validDockerID("gggggggggggg") {
		t.Fatal("accepted an unsafe Docker network argument")
	}
	if !validDockerID("abcdef012345") {
		t.Fatal("rejected a normal Docker network identifier")
	}
	if p, err := parseDestination("10.80.0.5"); err != nil || p.String() != "10.80.0.5/32" {
		t.Fatalf("parseDestination host IP = %v, %v", p, err)
	}
	if _, err := parseDestination("not-an-ip"); err == nil {
		t.Fatal("accepted invalid route destination")
	}
}
