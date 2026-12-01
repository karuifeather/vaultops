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

func TestRemotePostgresAndBackupConfigValidation(t *testing.T) {
	validJSON := `{
		"apiVersion":"vaultops.io/v1alpha1",
		"metadata":{"name":"home"},
		"deployment":{"runtime":"compose","location":"local"},
		"networking":{
			"lanAddress":"192.168.1.50",
			"local":{"hostname":"vault.example.com","requireWanIndependence":true},
			"remote":{
				"enabled":true,
				"provider":"cloudflare",
				"hostname":"vault.example.com",
				"tunnelID":"11111111-2222-3333-4444-555555555555",
				"accountID":"0123456789abcdef0123456789abcdef",
				"zoneID":"fedcba9876543210fedcba9876543210",
				"credentialsFile":"/etc/vaultops/cf-creds.json",
				"apiTokenFile":"/etc/vaultops/cf-api.token",
				"externalVerify":true
			}
		},
		"database":{"engine":"postgres","passwordFile":"/etc/vaultops/db.pw"},
		"backup":{"remote":{"provider":"r2","endpoint":"https://acct.r2.cloudflarestorage.com","bucket":"vault-backups","prefix":"home/prod","credentialsFile":"/etc/vaultops/r2.env","passwordFile":"/etc/vaultops/remote-restic.pw"}}
	}`
	path := filepath.Join(t.TempDir(), "valid.json")
	if err := os.WriteFile(path, []byte(validJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Read(path)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if cfg.EffectiveHostname() != "vault.example.com" || cfg.DatabaseEngine() != "postgres" || !cfg.HasRemoteProvider() {
		t.Fatalf("unexpected helper results: host=%s db=%s remote=%v", cfg.EffectiveHostname(), cfg.DatabaseEngine(), cfg.HasRemoteProvider())
	}

	invalidCases := map[string]string{
		"split horizon mismatch": strings.Replace(validJSON, `"hostname":"vault.example.com"`, `"hostname":"other.example.com"`, 1),
		"remote home.arpa":       strings.ReplaceAll(validJSON, `"vault.example.com"`, `"home.home.arpa"`),
		"bad tunnel uuid":        strings.Replace(validJSON, "11111111-2222-3333-4444-555555555555", "not-a-uuid", 1),
		"relative cred path":     strings.Replace(validJSON, "/etc/vaultops/cf-creds.json", "relative/creds.json", 1),
		"sqlite with pw":         strings.Replace(validJSON, `"postgres"`, `"sqlite"`, 1),
		"bad db engine":          strings.Replace(validJSON, `"postgres"`, `"mysql"`, 1),
		"http s3 endpoint":       strings.Replace(validJSON, "https://acct.r2.cloudflarestorage.com", "http://acct.r2.cloudflarestorage.com", 1),
		"bad backup prefix":      strings.Replace(validJSON, "home/prod", "home/prod/", 1),
		"remote props no prov":   `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"networking":{"remote":{"enabled":false,"hostname":"vault.example.com"}}}`,
		"bad update policy":      `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"updates":{"policy":"always"}}`,
		"zero retention":         `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"backup":{"retention":{"hourly":0,"daily":0,"weekly":0,"monthly":0}}}`,
		"bad backup schedule":    `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"backup":{"schedule":"hourly;rm -rf /"}}`,
		"bad ntfy http url":      `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"notifications":{"ntfy":{"url":"http://ntfy.example.com","topic":"vault"}}}`,
		"bad smtp email":         `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"notifications":{"smtp":{"host":"mail.example.com","port":587,"from":"invalid","to":"ops@example.com"}}}`,
		"bad smtp rel pw":        `{"apiVersion":"vaultops.io/v1alpha1","metadata":{"name":"home"},"deployment":{"runtime":"compose","location":"local"},"notifications":{"smtp":{"host":"mail.example.com","port":587,"from":"a@b.c","to":"d@e.f","passwordFile":"rel/pw"}}}`,
	}
	for name, body := range invalidCases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.json")
			if err := os.WriteFile(p, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Read(p); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestManagedPolicyDefaultsAndOverrides(t *testing.T) {
	def, err := NewLocal("home")
	if err != nil {
		t.Fatal(err)
	}
	out := def.EffectiveOutbound()
	if !out.Updates || !out.OffsiteBackups || out.Notifications || out.Push {
		t.Fatalf("unexpected default outbound policy: %+v", out)
	}
	ret := def.EffectiveRetention()
	if ret.Hourly != 24 || ret.Daily != 30 || ret.Weekly != 12 || ret.Monthly != 12 {
		t.Fatalf("unexpected default retention: %+v", ret)
	}
	if def.EffectiveBackupSchedule() != "hourly" || def.EffectiveVerificationSchedule() != "weekly" || def.EffectiveUpdatePolicy() != UpdatePolicyApproval {
		t.Fatalf("unexpected defaults: bkp=%s ver=%s upd=%s", def.EffectiveBackupSchedule(), def.EffectiveVerificationSchedule(), def.EffectiveUpdatePolicy())
	}

	raw := `{
		"apiVersion":"vaultops.io/v1alpha1",
		"metadata":{"name":"home"},
		"deployment":{"runtime":"compose","location":"local"},
		"networking":{"outbound":{"updates":false,"offsiteBackups":false,"notifications":true,"push":true}},
		"backup":{"schedule":"daily","retention":{"hourly":0,"daily":7,"weekly":4,"monthly":3},"verification":{"schedule":"Sun 03:00"}},
		"updates":{"policy":"unattended-patch"},
		"notifications":{
			"ntfy":{"url":"https://ntfy.example.com","topic":"vaultops-alerts","tokenFile":"/etc/vaultops/ntfy.tok"},
			"smtp":{"host":"smtp.example.com","port":587,"from":"vault@example.com","to":"ops@example.com","username":"vault","passwordFile":"/etc/vaultops/smtp.pw","starttls":true}
		}
	}`
	p := filepath.Join(t.TempDir(), "managed.json")
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Read(p)
	if err != nil {
		t.Fatalf("expected valid managed config: %v", err)
	}
	out = cfg.EffectiveOutbound()
	if out.Updates || out.OffsiteBackups || !out.Notifications || !out.Push {
		t.Fatalf("unexpected outbound overrides: %+v", out)
	}
	ret = cfg.EffectiveRetention()
	if ret.Hourly != 0 || ret.Daily != 7 || ret.Weekly != 4 || ret.Monthly != 3 {
		t.Fatalf("unexpected retention overrides: %+v", ret)
	}
	if cfg.EffectiveBackupSchedule() != "daily" || cfg.EffectiveVerificationSchedule() != "Sun 03:00" || cfg.EffectiveUpdatePolicy() != UpdatePolicyUnattended {
		t.Fatalf("unexpected policy overrides")
	}
}
