// Package compose renders the qualified Vaultwarden Compose stack.
package compose

import (
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"vaultops.local/foundation/internal/networkpolicy"
)

const ComposeFile = "compose.yaml"
const CaddyFile = "Caddyfile"
const OriginCaddyFile = "OriginCaddyfile"
const EnrollmentFile = "enrollment.env"
const VaultService = "vault"
const ProxyService = "proxy"
const OriginService = "origin"
const DBService = "db"
const TunnelService = "tunnel"
const ServiceUID = 10001
const ServiceGID = 10001

// Images carries OCI references for rendering and synthetic tests. Only
// QualifiedImages may supply images to the production apply workflow.
type Images struct {
	Vaultwarden string
	Caddy       string
	Restic      string
	Postgres    string
	Cloudflared string
}

func (i Images) VaultwardenDigest() string { return i.Vaultwarden }
func (i Images) CaddyDigest() string       { return i.Caddy }
func (i Images) ResticDigest() string      { return i.Restic }
func (i Images) PostgresDigest() string    { return i.Postgres }
func (i Images) CloudflaredDigest() string { return i.Cloudflared }

var imageRef = regexp.MustCompile(`^[a-z0-9./_-]+@sha256:[a-f0-9]{64}$`)
var hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// QualifiedImages supplies the pinned multi-arch OCI index digests for local
// Compose deployments. Vaultwarden 1.37.5 carries a maintainer-approved
// exception for upstream SQLite account-key-rotation issue #7927 until fixed.
func QualifiedImages() (Images, error) {
	return Images{
		Vaultwarden: "vaultwarden/server@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f",
		Caddy:       "caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b",
		Restic:      "ghcr.io/restic/restic@sha256:ccb3af1abb107769156f339823d746722eba67bed2d0590a775a566ae7fc2454",
		Postgres:    "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73",
		Cloudflared: "cloudflare/cloudflared@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6",
	}, nil
}

type Files struct {
	Compose     string
	Caddy       string
	OriginCaddy string
	Enrollment  string
}

type RenderOptions struct {
	Root              string
	Policy            networkpolicy.Policy
	Images            Images
	Hostname          string
	DatabaseEngine    string
	HasRemote         bool
	TunnelCredentials bool
}

func Hostname(name string) string { return name + ".home.arpa" }

// Render creates declarative files for a local SQLite deployment.
func Render(root string, policy networkpolicy.Policy, images Images, hostname string) (Files, error) {
	if hostname != Hostname(policy.Spec.Name) {
		return Files{}, errors.New("hostname must match the deployment local DNS name")
	}
	return RenderWithOptions(RenderOptions{
		Root: root, Policy: policy, Images: images, Hostname: hostname, DatabaseEngine: "sqlite",
	})
}

// RenderWithOptions creates declarative Compose and Caddy files for SQLite or
// PostgreSQL and optional isolated remote-tunnel ingress.
func RenderWithOptions(opts RenderOptions) (Files, error) {
	if !filepath.IsAbs(opts.Root) || filepath.Clean(opts.Root) != opts.Root || strings.ContainsAny(opts.Root, "\n\r") {
		return Files{}, errors.New("deployment root must be a clean absolute path")
	}
	if !imageRef.MatchString(opts.Images.Vaultwarden) || !imageRef.MatchString(opts.Images.Caddy) ||
		!imageRef.MatchString(opts.Images.Restic) {
		return Files{}, errors.New("all images must come from a qualified digest catalog")
	}
	dbEngine := opts.DatabaseEngine
	if dbEngine == "" {
		dbEngine = "sqlite"
	}
	if dbEngine != "sqlite" && dbEngine != "postgres" {
		return Files{}, errors.New("database engine must be sqlite or postgres")
	}
	if dbEngine == "postgres" && !imageRef.MatchString(opts.Images.Postgres) {
		return Files{}, errors.New("qualified PostgreSQL image digest is required")
	}
	if opts.HasRemote && !imageRef.MatchString(opts.Images.Cloudflared) {
		return Files{}, errors.New("qualified Cloudflared image digest is required")
	}
	if len(opts.Hostname) > 253 || !hostnamePattern.MatchString(opts.Hostname) {
		return Files{}, errors.New("hostname must be a valid DNS hostname")
	}
	if !opts.Policy.Spec.LANAddress.Is4() || opts.Policy.FrontBridge == "" || opts.Policy.AppBridge == "" ||
		!opts.Policy.ProxyFront.Is4() || !opts.Policy.ProxyApp.Is4() || !opts.Policy.VaultApp.Is4() {
		return Files{}, errors.New("complete network policy required")
	}
	if opts.HasRemote && (!opts.Policy.Spec.HasRemote || opts.Policy.RemoteBridge == "" || opts.Policy.OriginBridge == "" ||
		!opts.Policy.TunnelRemote.Is4() || !opts.Policy.ProxyOrigin.Is4() ||
		!opts.Policy.OriginApp.Is4() || !opts.Policy.RemoteGateway.Is4()) {
		return Files{}, errors.New("complete remote network policy required")
	}
	if dbEngine == "postgres" && !opts.Policy.DBApp.Is4() {
		return Files{}, errors.New("complete database network address required")
	}
	compose := renderComposeDocument(opts, dbEngine)
	caddy := BaseCaddyWithOptions(opts.Policy, opts.Hostname, false)
	var originCaddy string
	if opts.HasRemote {
		originCaddy = OriginCaddy(opts.Policy, opts.Hostname)
	}
	return Files{Compose: compose, Caddy: caddy, OriginCaddy: originCaddy, Enrollment: "SIGNUPS_ALLOWED=false\n"}, nil
}

func IsPrivateLAN(address netip.Addr) bool {
	return address.Is4() && address.IsPrivate() && !address.IsLoopback()
}
