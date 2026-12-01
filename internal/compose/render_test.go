package compose

import (
	"net/netip"
	"strings"
	"testing"

	"vaultops.local/foundation/internal/networkpolicy"
)

func testPolicy(t *testing.T) networkpolicy.Policy {
	t.Helper()
	p, err := networkpolicy.New(networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN:        netip.MustParsePrefix("192.168.7.0/24"),
		LANAddress: netip.MustParseAddr("192.168.7.10"), LANDevice: "eth0",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testImages() Images {
	return Images{
		Vaultwarden: "vaultwarden/server@sha256:" + strings.Repeat("a", 64),
		Caddy:       "caddy@sha256:" + strings.Repeat("b", 64),
		Restic:      "restic/restic@sha256:" + strings.Repeat("c", 64),
		Postgres:    "postgres@sha256:" + strings.Repeat("d", 64),
		Cloudflared: "cloudflare/cloudflared@sha256:" + strings.Repeat("e", 64),
	}
}

func TestQualifiedImagesAreDigestPinned(t *testing.T) {
	images, err := QualifiedImages()
	if err != nil {
		t.Fatalf("QualifiedImages() failed: %v", err)
	}
	for _, ref := range []string{
		images.VaultwardenDigest(),
		images.CaddyDigest(),
		images.ResticDigest(),
		images.PostgresDigest(),
		images.CloudflaredDigest(),
	} {
		if !imageRef.MatchString(ref) {
			t.Errorf("qualified image %q is not a valid digest reference", ref)
		}
	}
}

func TestRenderLocalStack(t *testing.T) {
	p := testPolicy(t)
	files, err := Render("/srv/vaultops/home", p, testImages(), Hostname(p.Spec.Name))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"enrollment.env", "INVITATIONS_ALLOWED: \"false\"",
		"ROCKET_PORT: \"8080\"", "user: \"10001:10001\"", "read_only: true",
		"pids_limit: 128", "mem_limit: 512m", "mem_limit: 256m",
		"192.168.7.10:443:8443/tcp", "external: true", p.FrontBridge,
		p.AppBridge, "/srv/vaultops/home/data:/data", "cap_drop: [ALL]",
	} {
		if !strings.Contains(files.Compose, want) {
			t.Errorf("Compose document missing %q", want)
		}
	}
	if strings.Count(files.Compose, "ports:") != 1 ||
		!strings.Contains(files.Caddy, "admin off") ||
		!strings.Contains(files.Caddy, "tls internal") ||
		!strings.Contains(files.Caddy, "reverse_proxy "+p.VaultApp.String()+":8080") {
		t.Fatal("local ingress is missing or unexpected ports were published")
	}
	if files.Enrollment != "SIGNUPS_ALLOWED=false\n" || strings.Count(files.Compose, "restart: \"no\"") != 2 {
		t.Fatal("registration or reboot startup defaults are unsafe")
	}
}

func TestRenderRejectsUnqualifiedOrMismatchedInput(t *testing.T) {
	p := testPolicy(t)
	for _, test := range []struct {
		root, hostname string
		images         Images
	}{
		{"/srv/home", Hostname(p.Spec.Name), Images{}},
		{"relative", Hostname(p.Spec.Name), testImages()},
		{"/srv/home", "other.home.arpa", testImages()},
		{"/srv/home", Hostname(p.Spec.Name), Images{Vaultwarden: "vaultwarden/server:latest", Caddy: testImages().Caddy, Restic: testImages().Restic}},
	} {
		if _, err := Render(test.root, p, test.images, test.hostname); err == nil {
			t.Errorf("accepted unsafe render input: %+v", test)
		}
	}
}

func TestParseServices(t *testing.T) {
	for _, input := range []string{
		`[{"Service":"vault","State":"running"},{"Service":"proxy","State":"running"}]`,
		"{\"Service\":\"vault\",\"State\":\"running\"}\n{\"Service\":\"proxy\",\"State\":\"running\"}",
	} {
		got, err := parseServices([]byte(input))
		if err != nil || len(got) != 2 || got[0].Name != VaultService || got[1].Name != ProxyService {
			t.Fatalf("parseServices(%q) = %+v, %v", input, got, err)
		}
	}
	if _, err := parseServices([]byte(`{"Service":`)); err == nil {
		t.Fatal("malformed observation accepted")
	}
}

func TestEnrollmentRestrictedToRecordedLAN(t *testing.T) {
	p := testPolicy(t)
	caddy, err := EnrollmentCaddy(p, netip.MustParseAddr("192.168.7.20"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(caddy, "not remote_ip 192.168.7.20") ||
		!strings.Contains(caddy, "path /api/accounts/register* /identity/accounts/register*") ||
		!strings.Contains(caddy, "respond @registrationDenied 403") {
		t.Fatal("registration route does not restrict the client")
	}
	for _, address := range []string{"192.168.8.20", "192.168.7.10", "::1"} {
		if _, err := EnrollmentCaddy(p, netip.MustParseAddr(address)); err == nil {
			t.Errorf("accepted enrollment client %s", address)
		}
	}
}

func TestRenderPostgresAndRemoteTunnel(t *testing.T) {
	p, err := networkpolicy.New(networkpolicy.Spec{
		Name: "home", Private: netip.MustParsePrefix("10.80.0.0/23"),
		LAN:        netip.MustParsePrefix("192.168.7.0/24"),
		LANAddress: netip.MustParseAddr("192.168.7.10"), LANDevice: "eth0",
		HasRemote: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	files, err := RenderWithOptions(RenderOptions{
		Root: "/srv/vaultops/home", Policy: p, Images: testImages(),
		Hostname: "vault.example.com", DatabaseEngine: "postgres", HasRemote: true, TunnelCredentials: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"db:", "POSTGRES_PASSWORD_FILE: /run/secrets/db-password",
		"db.env", "tunnel:", "/etc/cloudflared/config.yml",
		"origin:", p.OriginBridge, p.RemoteBridge, p.DBApp.String(),
		p.RemoteGateway.String() + ":8444:8444/tcp", p.OriginApp.String(), OriginCaddyFile,
	} {
		if !strings.Contains(files.Compose, want) {
			t.Errorf("Compose missing %q", want)
		}
	}
	if !strings.Contains(files.Caddy, "https://vault.example.com:8443") || strings.Contains(files.Caddy, ":8444") {
		t.Errorf("LAN Caddyfile unexpected:\n%s", files.Caddy)
	}
	for _, want := range []string{
		"http://vault.example.com:8444", "respond /admin* 403", "reverse_proxy " + p.VaultApp.String() + ":8080",
	} {
		if !strings.Contains(files.OriginCaddy, want) {
			t.Errorf("OriginCaddyfile missing %q", want)
		}
	}
	if strings.Count(files.Compose, "ports:") != 2 {
		t.Fatal("expected exactly proxy LAN port and origin remote-gateway port")
	}
}
