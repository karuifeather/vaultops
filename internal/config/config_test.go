package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vaultops.json")
	if err := WriteInitial(path, "home-vault"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("config mode = %o, want 0600", info.Mode().Perm())
	}
	c, err := Read(path)
	if err != nil || c.Metadata.Name != "home-vault" || c.Networking.Remote.Enabled {
		t.Fatalf("Read() = %+v, %v", c, err)
	}
	if err := WriteInitial(path, "other"); err == nil {
		t.Fatal("init replaced an existing configuration")
	}
	c, err = Read(path)
	if err != nil || c.Metadata.Name != "home-vault" {
		t.Fatalf("existing configuration changed: %+v, %v", c, err)
	}
}

func TestInvalidConfiguration(t *testing.T) {
	base := `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"}}`
	cases := map[string]string{
		"unknown":          strings.TrimSuffix(base, "}") + `,"password":"secret"}`,
		"duplicate":        strings.Replace(base, `"name":"home"`, `"name":"home","name":"other"`, 1),
		"nested duplicate": strings.TrimSuffix(base, "}") + `,"networking":{"remote":{"enabled":false,"enabled":true}}}`,
		"remote":           strings.TrimSuffix(base, "}") + `,"networking":{"remote":{"enabled":true}}}`,
		"null":             strings.TrimSuffix(base, "}") + `,"networking":null}`,
		"unsupported":      strings.Replace(base, `"compose"`, `"kubernetes"`, 1),
		"trailing":         base + ` {}`,
		"empty name":       strings.Replace(base, `"home"`, `""`, 1),
		"invalid name":     strings.Replace(base, `"home"`, `"Home-"`, 1),
		"malformed":        base[:len(base)-1],
		"unsafe CIDR":      strings.TrimSuffix(base, "}") + `,"networking":{"privateCIDR":"10.80.1.0/23"}}`,
		"empty CIDR":       strings.TrimSuffix(base, "}") + `,"networking":{"privateCIDR":""}}`,
		"public listener":  strings.TrimSuffix(base, "}") + `,"networking":{"lanAddress":"8.8.8.8"}}`,
		"IPv6 listener":    strings.TrimSuffix(base, "}") + `,"networking":{"lanAddress":"fd00::1"}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Read(path); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestAcceptLANAddress(t *testing.T) {
	value := "192.168.40.10"
	c, err := NewLocal("home")
	if err != nil {
		t.Fatal(err)
	}
	c.Networking.LANAddress = &value
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectSpecialFilesAndLargeInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", maxBytes+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("oversized input accepted")
	}
}

func TestInitRejectsBadNameWithoutCreatingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, name := range []string{"", "Home", "home-", strings.Repeat("a", 41)} {
		if err := WriteInitial(path, name); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected config after invalid init: %v", err)
	}
	if err := WriteInitialWithOptions(filepath.Join(t.TempDir(), "lan.json"), "home", "192.168.40.10", "10.80.0.0/23"); err != nil {
		t.Fatalf("WriteInitialWithOptions failed: %v", err)
	}
	if err := WriteInitialWithOptions(filepath.Join(t.TempDir(), "bad-lan.json"), "home", "8.8.8.8", ""); err == nil {
		t.Fatal("WriteInitialWithOptions accepted public LAN IP")
	}
	if err := WriteInitial(filepath.Join(t.TempDir(), "missing", "vaultops.json"), "home"); err == nil {
		t.Fatal("WriteInitial succeeded in missing directory")
	}
}

func TestConfigDigestAndJSONArrays(t *testing.T) {
	c, err := NewLocal("home")
	if err != nil {
		t.Fatal(err)
	}
	d1, err := c.Digest()
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := NewLocal("other")
	d2, err := c2.Digest()
	if err != nil || d1 == d2 {
		t.Fatalf("unexpected digests: %x vs %x (%v)", d1, d2, err)
	}
	path := filepath.Join(t.TempDir(), "arr.json")
	if err := os.WriteFile(path, []byte(`{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"extra":[1,2]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("accepted unknown array field")
	}
}
