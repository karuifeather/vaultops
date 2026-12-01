// Package networking validates and allocates deployment-owned IPv4 subnets.
package networking

import (
	"errors"
	"net/netip"
)

const ownedBits = 23 // Two /24 networks for the local ingress and app roles.

var errInvalidCIDR = errors.New("privateCIDR must be a canonical private IPv4 /23")

// ParseOwnedCIDR accepts only a private, aligned /23 for two owned networks.
func ParseOwnedCIDR(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() != ownedBits ||
		prefix.Masked() != prefix || !prefix.Addr().IsPrivate() {
		return netip.Prefix{}, errInvalidCIDR
	}
	return prefix, nil
}

// Choose returns a conflict-free owned subnet or refuses an unresolved plan.
func Choose(occupied []netip.Prefix, requested string) (netip.Prefix, error) {
	if requested != "" {
		prefix, err := ParseOwnedCIDR(requested)
		if err != nil {
			return netip.Prefix{}, err
		}
		if conflicts(prefix, occupied) {
			return netip.Prefix{}, errors.New("requested privateCIDR overlaps a known host or runtime network")
		}
		return prefix, nil
	}
	for third := 0; third < 256; third += 2 {
		candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 80, byte(third), 0}), ownedBits)
		if !conflicts(candidate, occupied) {
			return candidate, nil
		}
	}
	for second := 28; second <= 31; second++ {
		for third := 0; third < 256; third += 2 {
			candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, byte(second), byte(third), 0}), ownedBits)
			if !conflicts(candidate, occupied) {
				return candidate, nil
			}
		}
	}
	for third := 240; third < 256; third += 2 {
		candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(third), 0}), ownedBits)
		if !conflicts(candidate, occupied) {
			return candidate, nil
		}
	}
	return netip.Prefix{}, errors.New("no conflict-free private /23 is available in the approved pools")
}

func conflicts(candidate netip.Prefix, occupied []netip.Prefix) bool {
	for _, other := range occupied {
		if other.IsValid() && candidate.Overlaps(other) {
			return true
		}
	}
	return false
}
