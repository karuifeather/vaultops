package preflight

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
)

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

// LAN describes the exact local listener and source range allowed into HTTPS.
type LAN struct {
	Interface string
	Address   netip.Addr
	Prefix    netip.Prefix
}

// FindLAN refuses addresses that are absent, ambiguous or on a down interface.
func FindLAN(ctx context.Context, run Runner, listener netip.Addr) (LAN, error) {
	var found LAN
	output, err := run(ctx, "ip", "-j", "address", "show")
	if err != nil {
		return found, errors.New("cannot inspect LAN listener interface")
	}
	var interfaces []struct {
		Name      string   `json:"ifname"`
		Flags     []string `json:"flags"`
		Addresses []struct {
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(output, &interfaces); err != nil {
		return found, errors.New("LAN interface information is invalid")
	}
	for _, iface := range interfaces {
		for _, candidate := range iface.Addresses {
			address, err := netip.ParseAddr(candidate.Local)
			if err != nil || address != listener {
				continue
			}
			if found.Address.IsValid() || !interfaceName.MatchString(iface.Name) ||
				iface.Name == "lo" || !hasFlag(iface.Flags, "UP") ||
				candidate.Prefix < 8 || candidate.Prefix > 30 {
				return LAN{}, errors.New("LAN listener interface is ambiguous or unsuitable")
			}
			found = LAN{Interface: iface.Name, Address: listener,
				Prefix: netip.PrefixFrom(listener, candidate.Prefix).Masked()}
		}
	}
	if !found.Address.IsValid() {
		return LAN{}, errors.New("lanAddress is not assigned to an active host interface")
	}
	return found, nil
}

func hasFlag(flags []string, target string) bool {
	for _, flag := range flags {
		if flag == target {
			return true
		}
	}
	return false
}
