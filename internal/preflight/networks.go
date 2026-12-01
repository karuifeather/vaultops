// Package preflight reads host facts without changing owned or unrelated state.
package preflight

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Runner executes fixed, read-only host inspection commands.
type Runner func(context.Context, ...string) ([]byte, error)

type route struct {
	Dst string `json:"dst"`
}

type address struct {
	AddrInfo []struct {
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
	} `json:"addr_info"`
}

type dockerNetwork struct {
	Driver string `json:"Driver"`
	IPAM   struct {
		Config []struct {
			Subnet string `json:"Subnet"`
		} `json:"Config"`
	} `json:"IPAM"`
}

// Networks collects specific IPv4/IPv6 routes, interface ranges and Docker subnets.
// Any missing source makes allocation unsafe, so an inspection error is terminal.
func Networks(ctx context.Context, run Runner) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, args := range [][]string{
		{"ip", "-j", "route", "show", "table", "all"},
		{"ip", "-j", "-6", "route", "show", "table", "all"},
	} {
		output, err := run(ctx, args...)
		if err != nil {
			return nil, errors.New("cannot inspect host routes; private CIDR allocation is blocked")
		}
		var routes []route
		if err := json.Unmarshal(output, &routes); err != nil {
			return nil, errors.New("host route output is invalid")
		}
		for _, entry := range routes {
			if entry.Dst == "default" {
				continue
			}
			prefix, err := parseDestination(entry.Dst)
			if err != nil {
				return nil, errors.New("host route contains an unknown destination")
			}
			if prefix.Bits() == 0 {
				continue
			}
			prefixes = append(prefixes, prefix)
		}
	}
	output, err := run(ctx, "ip", "-j", "address", "show")
	if err != nil {
		return nil, errors.New("cannot inspect host interface addresses")
	}
	var addresses []address
	if err := json.Unmarshal(output, &addresses); err != nil {
		return nil, errors.New("host interface output is invalid")
	}
	for _, iface := range addresses {
		for _, entry := range iface.AddrInfo {
			prefix, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", entry.Local, entry.Prefixlen))
			if err != nil {
				return nil, errors.New("host interface contains an unknown address")
			}
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	output, err = run(ctx, "docker", "network", "ls", "-q")
	if err != nil {
		return nil, errors.New("cannot inspect Docker networks")
	}
	ids := strings.Fields(string(output))
	if len(ids) > 256 {
		return nil, errors.New("too many Docker networks to inspect safely")
	}
	for _, id := range ids {
		if !validDockerID(id) {
			return nil, errors.New("Docker returned an invalid network identifier")
		}
	}
	if len(ids) != 0 {
		args := append([]string{"docker", "network", "inspect"}, ids...)
		output, err = run(ctx, args...)
		if err != nil {
			return nil, errors.New("cannot inspect Docker network subnets")
		}
		var networks []dockerNetwork
		if err := json.Unmarshal(output, &networks); err != nil || len(networks) != len(ids) {
			return nil, errors.New("Docker network output is incomplete")
		}
		for _, network := range networks {
			if len(network.IPAM.Config) == 0 && network.Driver != "host" && network.Driver != "null" {
				return nil, errors.New("Docker network has unknown address allocation")
			}
			for _, entry := range network.IPAM.Config {
				prefix, err := netip.ParsePrefix(entry.Subnet)
				if err != nil {
					return nil, errors.New("Docker network has an invalid subnet")
				}
				prefixes = append(prefixes, prefix.Masked())
			}
		}
	}
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].String() < prefixes[j].String() })
	return prefixes, nil
}

func parseDestination(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func validDockerID(value string) bool {
	if len(value) < 12 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			if char < 'a' || char > 'f' {
				return false
			}
		}
	}
	return true
}
