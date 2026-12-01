// Package compose renders the qualified, local-only Vaultwarden stack.
package compose

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"vaultops.local/foundation/internal/networkpolicy"
)

const ComposeFile = "compose.yaml"
const CaddyFile = "Caddyfile"
const EnrollmentFile = "enrollment.env"
const VaultService = "vault"
const ProxyService = "proxy"
const ServiceUID = 10001
const ServiceGID = 10001

// Images carries OCI references for rendering and synthetic tests. Only
// QualifiedImages may supply images to the production apply workflow.
type Images struct {
	Vaultwarden string
	Caddy       string
	Restic      string
}

func (i Images) VaultwardenDigest() string { return i.Vaultwarden }
func (i Images) CaddyDigest() string       { return i.Caddy }
func (i Images) ResticDigest() string      { return i.Restic }

var imageRef = regexp.MustCompile(`^[a-z0-9./_-]+@sha256:[a-f0-9]{64}$`)
var hostnamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}\.home\.arpa$`)

// QualifiedImages supplies the pinned multi-arch OCI index digests for local
// Compose deployments. Vaultwarden 1.37.5 carries a maintainer-approved
// exception for upstream SQLite account-key-rotation issue #7927 until fixed.
func QualifiedImages() (Images, error) {
	return Images{
		Vaultwarden: "vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f",
		Caddy:       "caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b",
		Restic:      "ghcr.io/restic/restic@sha256:ccb3af1abb107769156f339823d746722eba67bed2d0590a775a566ae7fc2454",
	}, nil
}

type Files struct {
	Compose    string
	Caddy      string
	Enrollment string
}

func Hostname(name string) string { return name + ".home.arpa" }

// Render creates declarative files only. The caller must install and verify
// the deployment-owned network policy before starting either container.
func Render(root string, policy networkpolicy.Policy, images Images, hostname string) (Files, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, "\n\r") {
		return Files{}, errors.New("deployment root must be a clean absolute path")
	}
	if !imageRef.MatchString(images.Vaultwarden) || !imageRef.MatchString(images.Caddy) ||
		!imageRef.MatchString(images.Restic) {
		return Files{}, errors.New("all images must come from a qualified digest catalog")
	}
	if !hostnamePattern.MatchString(hostname) || hostname != Hostname(policy.Spec.Name) {
		return Files{}, errors.New("hostname must match the deployment local DNS name")
	}
	if !policy.Spec.LANAddress.Is4() || policy.FrontBridge == "" || policy.AppBridge == "" ||
		!policy.ProxyFront.Is4() || !policy.ProxyApp.Is4() || !policy.VaultApp.Is4() {
		return Files{}, errors.New("complete network policy required")
	}
	// JSON strings are valid YAML scalars and keep absolute paths and labels
	// unambiguous in the rendered Compose document.
	q := func(s string) string { return fmt.Sprintf("%q", s) }
	compose := fmt.Sprintf(`name: %s
services:
  vault:
    image: %s
    user: "%d:%d"
    restart: "no"
    read_only: true
    pids_limit: 128
    mem_limit: 512m
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    tmpfs:
      - "/tmp:rw,noexec,nosuid,size=64m"
    env_file: %s
    environment:
      DOMAIN: %s
      ROCKET_PORT: "%d"
      INVITATIONS_ALLOWED: "false"
    volumes:
      - %s
    networks:
      app:
        ipv4_address: %s
  proxy:
    image: %s
    user: "%d:%d"
    restart: "no"
    read_only: true
    pids_limit: 128
    mem_limit: 256m
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    tmpfs:
      - "/tmp:rw,noexec,nosuid,size=64m"
    environment:
      XDG_CONFIG_HOME: /tmp/caddy-config
    ports:
      - %s
    volumes:
      - %s
      - %s
    networks:
      front:
        ipv4_address: %s
      app:
        ipv4_address: %s
networks:
  front:
    external: true
    name: %s
  app:
    external: true
    name: %s
`, q(policy.Spec.Name), q(images.Vaultwarden), ServiceUID, ServiceGID,
		q(filepath.Join(root, EnrollmentFile)), q("https://"+hostname), networkpolicy.AppPort,
		q(filepath.Join(root, "data")+":/data"), policy.VaultApp,
		q(images.Caddy), ServiceUID, ServiceGID,
		q(policy.Spec.LANAddress.String()+":443:8443/tcp"),
		q(filepath.Join(root, CaddyFile)+":/etc/caddy/Caddyfile:ro"),
		q(filepath.Join(root, "caddy-data")+":/data"),
		policy.ProxyFront, policy.ProxyApp, q(policy.FrontBridge), q(policy.AppBridge))
	caddy := BaseCaddy(policy)
	return Files{Compose: compose, Caddy: caddy, Enrollment: "SIGNUPS_ALLOWED=false\n"}, nil
}

func IsPrivateLAN(address netip.Addr) bool {
	return address.Is4() && address.IsPrivate() && !address.IsLoopback()
}
