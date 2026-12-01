package preflight

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestFindLAN(t *testing.T) {
	listener := netip.MustParseAddr("192.168.40.10")
	for _, tc := range []struct {
		name, response string
		fail           bool
	}{
		{"assigned", `[{"ifname":"eno1","flags":["UP"],"addr_info":[{"local":"192.168.40.10","prefixlen":24}]}]`, false},
		{"absent", `[]`, true},
		{"down", `[{"ifname":"eno1","flags":[],"addr_info":[{"local":"192.168.40.10","prefixlen":24}]}]`, true},
		{"loopback", `[{"ifname":"lo","flags":["UP"],"addr_info":[{"local":"192.168.40.10","prefixlen":24}]}]`, true},
		{"ambiguous", `[{"ifname":"a","flags":["UP"],"addr_info":[{"local":"192.168.40.10","prefixlen":24}]},{"ifname":"b","flags":["UP"],"addr_info":[{"local":"192.168.40.10","prefixlen":24}]}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, args ...string) ([]byte, error) {
				if len(args) != 4 || args[0] != "ip" {
					return nil, errors.New("unexpected command")
				}
				return []byte(tc.response), nil
			}
			got, err := FindLAN(context.Background(), run, listener)
			if tc.fail && err == nil || !tc.fail && (err != nil || got.Interface != "eno1" || got.Prefix.String() != "192.168.40.0/24") {
				t.Fatalf("FindLAN() = %+v, %v", got, err)
			}
		})
	}
}
