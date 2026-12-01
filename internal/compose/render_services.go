package compose

import (
	"fmt"
	"path/filepath"
	"strings"

	"vaultops.local/foundation/internal/networkpolicy"
)

func renderComposeDocument(opts RenderOptions, dbEngine string) string {
	q := func(s string) string { return fmt.Sprintf("%q", s) }
	var b strings.Builder
	fmt.Fprintf(&b, "name: %s\nservices:\n", q(opts.Policy.Spec.Name))
	renderVaultService(&b, opts, dbEngine, q)
	if dbEngine == "postgres" {
		renderPostgresService(&b, opts, q)
	}
	renderProxyService(&b, opts, q)
	if opts.HasRemote {
		renderOriginService(&b, opts, q)
		renderTunnelService(&b, opts, q)
	}
	renderNetworksSection(&b, opts, q)
	return b.String()
}

func renderVaultService(b *strings.Builder, opts RenderOptions, dbEngine string, q func(string) string) {
	fmt.Fprintf(b, `  vault:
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
    env_file:
      - %s
`, q(opts.Images.Vaultwarden), ServiceUID, ServiceGID, q(filepath.Join(opts.Root, EnrollmentFile)))
	if dbEngine == "postgres" {
		fmt.Fprintf(b, "      - %s\n", q(filepath.Join(opts.Root, "secrets", "db.env")))
	}
	fmt.Fprintf(b, `    environment:
      DOMAIN: %s
      ROCKET_PORT: "%d"
      INVITATIONS_ALLOWED: "false"
`, q("https://"+opts.Hostname), networkpolicy.AppPort)
	if dbEngine == "postgres" {
		b.WriteString("    depends_on:\n      db:\n        condition: service_healthy\n")
	}
	fmt.Fprintf(b, `    volumes:
      - %s
    networks:
      app:
        ipv4_address: %s
`, q(filepath.Join(opts.Root, "data")+":/data"), opts.Policy.VaultApp)
	renderLogging(b)
}

func renderPostgresService(b *strings.Builder, opts RenderOptions, q func(string) string) {
	fmt.Fprintf(b, `  db:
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
      - "/var/run/postgresql:rw,noexec,nosuid,size=16m"
    environment:
      POSTGRES_USER: vaultwarden
      POSTGRES_DB: vaultwarden
      POSTGRES_PASSWORD_FILE: /run/secrets/db-password
      PGDATA: /var/lib/postgresql/data/pgdata
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U vaultwarden -d vaultwarden"]
      interval: 5s
      timeout: 3s
      retries: 10
    volumes:
      - %s
      - %s
    networks:
      app:
        ipv4_address: %s
`, q(opts.Images.Postgres), ServiceUID, ServiceGID,
		q(filepath.Join(opts.Root, "postgres")+":/var/lib/postgresql/data"),
		q(filepath.Join(opts.Root, "secrets", "db-password")+":/run/secrets/db-password:ro"),
		opts.Policy.DBApp)
	renderLogging(b)
}

func renderProxyService(b *strings.Builder, opts RenderOptions, q func(string) string) {
	fmt.Fprintf(b, `  proxy:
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
`, q(opts.Images.Caddy), ServiceUID, ServiceGID,
		q(opts.Policy.Spec.LANAddress.String()+":443:8443/tcp"),
		q(filepath.Join(opts.Root, CaddyFile)+":/etc/caddy/Caddyfile:ro"),
		q(filepath.Join(opts.Root, "caddy-data")+":/data"),
		opts.Policy.ProxyFront, opts.Policy.ProxyApp)
	renderLogging(b)
}

func renderOriginService(b *strings.Builder, opts RenderOptions, q func(string) string) {
	fmt.Fprintf(b, `  origin:
    image: %s
    user: "%d:%d"
    restart: "no"
    read_only: true
    pids_limit: 128
    mem_limit: 128m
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
    networks:
      origin:
        ipv4_address: %s
      app:
        ipv4_address: %s
`, q(opts.Images.Caddy), ServiceUID, ServiceGID,
		q(opts.Policy.RemoteGateway.String()+":8444:8444/tcp"),
		q(filepath.Join(opts.Root, OriginCaddyFile)+":/etc/caddy/Caddyfile:ro"),
		opts.Policy.ProxyOrigin, opts.Policy.OriginApp)
	renderLogging(b)
}

func renderTunnelService(b *strings.Builder, opts RenderOptions, q func(string) string) {
	fmt.Fprintf(b, `  tunnel:
    image: %s
    user: "%d:%d"
    restart: "no"
    read_only: true
    pids_limit: 64
    mem_limit: 128m
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    tmpfs:
      - "/tmp:rw,noexec,nosuid,size=32m"
`, q(opts.Images.Cloudflared), ServiceUID, ServiceGID)
	if opts.TunnelCredentials {
		fmt.Fprintf(b, `    command: ["tunnel", "--no-autoupdate", "--config", "/etc/cloudflared/config.yml", "run"]
    volumes:
      - %s
      - %s
`, q(filepath.Join(opts.Root, "cloudflared", "config.yml")+":/etc/cloudflared/config.yml:ro"),
			q(filepath.Join(opts.Root, "secrets", "cf-credentials.json")+":/etc/cloudflared/credentials.json:ro"))
	} else {
		fmt.Fprintf(b, `    command: ["tunnel", "--no-autoupdate", "run"]
    env_file:
      - %s
`, q(filepath.Join(opts.Root, "secrets", "tunnel.env")))
	}
	fmt.Fprintf(b, `    networks:
      remote:
        ipv4_address: %s
`, opts.Policy.TunnelRemote)
	renderLogging(b)
}

func renderLogging(b *strings.Builder) {
	b.WriteString(`    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
`)
}

func renderNetworksSection(b *strings.Builder, opts RenderOptions, q func(string) string) {
	fmt.Fprintf(b, `networks:
  front:
    external: true
    name: %s
  app:
    external: true
    name: %s
`, q(opts.Policy.FrontBridge), q(opts.Policy.AppBridge))
	if opts.HasRemote {
		fmt.Fprintf(b, `  origin:
    external: true
    name: %s
  remote:
    external: true
    name: %s
`, q(opts.Policy.OriginBridge), q(opts.Policy.RemoteBridge))
	}
}
