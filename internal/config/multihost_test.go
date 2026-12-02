package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMultihostConfigValidation(t *testing.T) {
	valid := `{
		"apiVersion": "vaultops.io/v1alpha1",
		"metadata": {"name": "home"},
		"deployment": {"runtime": "compose", "location": "local"},
		"inventory": {
			"nodes": [
				{
					"id": "laptop",
					"address": "192.168.1.101",
					"local": true,
					"arch": "amd64",
					"reserveMemoryMiB": 2048,
					"storageClass": "nvme",
					"wiredNetwork": true,
					"alwaysOn": true,
					"failureDomain": {"power": "ups-a", "network": "lan-sw1"}
				},
				{
					"id": "pi",
					"address": "192.168.1.102",
					"arch": "arm64",
					"reserveMemoryMiB": 512,
					"storageClass": "ssd",
					"ssh": {
						"user": "vaultops",
						"port": 22,
						"keyFile": "/etc/vaultops/id_ed25519",
						"knownHostsFile": "/etc/vaultops/known_hosts",
						"hostKeyFingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
					},
					"failureDomain": {"power": "wall-b", "network": "lan-sw1"}
				}
			]
		},
		"placement": {"vault": "laptop", "db": "laptop", "proxy": "laptop", "backup": "pi", "monitoring": "pi"},
		"networking": {
			"lanAddress": "192.168.1.101",
			"multihost": {"transport": "wireguard", "overlayCIDR": "10.82.0.0/24", "listenPort": 51820}
		},
		"database": {"engine": "sqlite"}
	}`
	path := filepath.Join(t.TempDir(), "multihost.json")
	if err := os.WriteFile(path, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Read(path)
	if err != nil {
		t.Fatalf("Read valid multihost config failed: %v", err)
	}
	if !c.IsMultihost() || len(c.Inventory.Nodes) != 2 {
		t.Fatalf("unexpected multihost config: %+v", c)
	}

	invalidCases := map[string]string{
		"duplicate node id": `{
			"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},
			"inventory":{"nodes":[{"id":"n1","address":"192.168.1.10"},{"id":"n1","address":"192.168.1.11"}]}
		}`,
		"public node address": `{
			"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},
			"inventory":{"nodes":[{"id":"n1","address":"8.8.8.8"}]}
		}`,
		"bad ssh fingerprint": `{
			"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},
			"inventory":{"nodes":[{"id":"n1","address":"192.168.1.10","ssh":{"user":"ops","keyFile":"/etc/k","knownHostsFile":"/etc/kh","hostKeyFingerprint":"MD5:deadbeef"}}]}
		}`,
		"sqlite split placement": `{
			"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},
			"inventory":{"nodes":[{"id":"n1","address":"192.168.1.10"},{"id":"n2","address":"192.168.1.11"}]},
			"placement":{"vault":"n1","db":"n2"}
		}`,
		"unknown placement node": `{
			"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},
			"inventory":{"nodes":[{"id":"n1","address":"192.168.1.10"}]},
			"placement":{"backup":"missing"}
		}`,
		"byo-vlan outside subnet": `{
			"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},
			"inventory":{"nodes":[{"id":"n1","address":"192.168.1.10","vlanAddress":"10.90.0.10"},{"id":"n2","address":"192.168.1.11","vlanAddress":"10.91.0.11"}]},
			"networking":{"multihost":{"transport":"byo-vlan","vlanCIDR":"10.90.0.0/24"}}
		}`,
	}
	for name, body := range invalidCases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.json")
			if err := os.WriteFile(p, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Read(p); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}
