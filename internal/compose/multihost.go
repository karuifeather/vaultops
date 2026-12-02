package compose

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"vaultops.local/foundation/internal/networkpolicy"
)

type NodeRenderOptions struct {
	DeploymentName    string
	NodeID            string
	Root              string
	Policy            networkpolicy.Policy
	Images            Images
	Hostname          string
	DatabaseEngine    string
	HasRemote         bool
	TunnelCredentials bool
	Components        []string
	BindIP            netip.Addr // Private overlay or BYO-VLAN IP for cross-host bindings (never 0.0.0.0)
	VaultUpstream     string     // e.g., "10.82.0.1:8080" when proxy/origin is on a different node from vault
	DBHost            string     // e.g., "10.82.0.2" when postgres is on a different node from vault
}

type NodeFiles struct {
	NodeID      string   `json:"nodeID"`
	Components  []string `json:"components"`
	Compose     string   `json:"compose,omitempty"`
	Caddy       string   `json:"caddy,omitempty"`
	OriginCaddy string   `json:"originCaddy,omitempty"`
	Enrollment  string   `json:"enrollment,omitempty"`
}

// RenderNodeFiles produces an explicit per-host Compose bundle containing only
// the services placed on that node, binding cross-host ports strictly to BindIP.
func RenderNodeFiles(opts NodeRenderOptions) (NodeFiles, error) {
	if !filepath.IsAbs(opts.Root) || filepath.Clean(opts.Root) != opts.Root || strings.ContainsAny(opts.Root, "\n\r") {
		return NodeFiles{}, errors.New("node deployment root must be a clean absolute path")
	}
	if !imageRef.MatchString(opts.Images.Vaultwarden) || !imageRef.MatchString(opts.Images.Caddy) || !imageRef.MatchString(opts.Images.Restic) {
		return NodeFiles{}, errors.New("all images must come from a qualified digest catalog")
	}
	if len(opts.Components) == 0 {
		return NodeFiles{NodeID: opts.NodeID}, nil
	}
	hasVault := slices.Contains(opts.Components, "vault")
	hasDB := slices.Contains(opts.Components, "db") && opts.DatabaseEngine == "postgres"
	hasProxy := slices.Contains(opts.Components, "proxy")
	hasRemote := slices.Contains(opts.Components, "remote") && opts.HasRemote
	if !hasVault && !hasDB && !hasProxy && !hasRemote {
		// Node runs host/worker roles (backup, monitoring) without persistent core daemon services.
		return NodeFiles{NodeID: opts.NodeID, Components: opts.Components}, nil
	}
	if opts.VaultUpstream != "" && !hasVault && !opts.BindIP.Is4() {
		return NodeFiles{}, errors.New("cross-host proxy/origin requires valid private mesh IP")
	}
	if (opts.VaultUpstream != "" && hasVault) || (opts.DBHost != "" && hasDB) {
		if !opts.BindIP.Is4() || !opts.BindIP.IsPrivate() {
			return NodeFiles{}, errors.New("cross-host service exposure requires a private mesh/VLAN bind IPv4")
		}
	}
	out := NodeFiles{NodeID: opts.NodeID, Components: opts.Components}
	if hasVault {
		out.Enrollment = "SIGNUPS_ALLOWED=false\n"
	}
	if hasProxy {
		upstream := fmt.Sprintf("%s:%d", opts.Policy.VaultApp, networkpolicy.AppPort)
		if !hasVault && opts.VaultUpstream != "" {
			upstream = opts.VaultUpstream
		}
		out.Caddy = CaddyWithUpstream(opts.Hostname, upstream, false)
	}
	if hasRemote {
		upstream := fmt.Sprintf("%s:%d", opts.Policy.VaultApp, networkpolicy.AppPort)
		if !hasVault && opts.VaultUpstream != "" {
			upstream = opts.VaultUpstream
		}
		out.OriginCaddy = OriginCaddyWithUpstream(opts.Hostname, upstream)
	}
	out.Compose = renderNodeCompose(opts, hasVault, hasDB, hasProxy, hasRemote)
	return out, nil
}

// CaddyWithUpstream renders a LAN HTTPS Caddyfile targeting an explicit upstream.
func CaddyWithUpstream(hostname, upstream string, enrollment bool) string {
	signupBlock := "\n\t@blocked path /api/accounts/register /identity/accounts/register /identity/accounts/register/*\n\trespond @blocked 403"
	if enrollment {
		signupBlock = ""
	}
	return fmt.Sprintf(`{
	admin off
	auto_https disable_redirects
	local_certs
}

https://%s:8443 {
	tls internal%s
	@admin path /admin /admin/*
	respond @admin 403
	reverse_proxy %s
}
`, hostname, signupBlock, upstream)
}

// OriginCaddyWithUpstream renders the remote-only origin Caddyfile targeting an explicit upstream.
func OriginCaddyWithUpstream(hostname, upstream string) string {
	return fmt.Sprintf(`{
	admin off
	auto_https disable_redirects
	local_certs
}

http://%s:8444, http://127.0.0.1:8444, :8444 {
	@admin path /admin /admin/*
	respond @admin 403
	@blocked path /api/accounts/register /identity/accounts/register /identity/accounts/register/*
	respond @blocked 403
	reverse_proxy %s
}
`, hostname, upstream)
}

func renderNodeCompose(opts NodeRenderOptions, hasVault, hasDB, hasProxy, hasRemote bool) string {
	q := func(s string) string { return fmt.Sprintf("%q", s) }
	baseOpts := RenderOptions{
		Root: opts.Root, Policy: opts.Policy, Images: opts.Images,
		Hostname: opts.Hostname, DatabaseEngine: opts.DatabaseEngine,
		HasRemote: hasRemote, TunnelCredentials: opts.TunnelCredentials,
	}
	var b strings.Builder
	fmt.Fprintf(&b, "name: %s\nservices:\n", q(opts.DeploymentName))
	if hasVault {
		renderVaultService(&b, baseOpts, opts.DatabaseEngine, q)
		if opts.VaultUpstream == "expose" && opts.BindIP.Is4() {
			fmt.Fprintf(&b, "    ports:\n      - %s\n", q(fmt.Sprintf("%s:%d:%d/tcp", opts.BindIP, networkpolicy.AppPort, networkpolicy.AppPort)))
		}
	}
	if hasDB {
		renderPostgresService(&b, baseOpts, q)
		if opts.DBHost == "expose" && opts.BindIP.Is4() {
			fmt.Fprintf(&b, "    ports:\n      - %s\n", q(fmt.Sprintf("%s:%d:%d/tcp", opts.BindIP, networkpolicy.DBPort, networkpolicy.DBPort)))
		}
	}
	if hasProxy {
		renderProxyService(&b, baseOpts, q)
	}
	if hasRemote {
		renderOriginService(&b, baseOpts, q)
		renderTunnelService(&b, baseOpts, q)
	}
	fmt.Fprintf(&b, "networks:\n  app:\n    external: true\n    name: %s\n", q(opts.Policy.AppBridge))
	if hasProxy {
		fmt.Fprintf(&b, "  front:\n    external: true\n    name: %s\n", q(opts.Policy.FrontBridge))
	}
	if hasRemote {
		fmt.Fprintf(&b, "  origin:\n    external: true\n    name: %s\n  remote:\n    external: true\n    name: %s\n",
			q(opts.Policy.OriginBridge), q(opts.Policy.RemoteBridge))
	}
	return b.String()
}
