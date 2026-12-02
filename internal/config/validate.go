package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"vaultops.local/foundation/internal/networking"
)

var (
	dnsHostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	tunnelIDPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hex32Pattern       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	endpointPattern    = regexp.MustCompile(`^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?$`)
	bucketPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	prefixPattern      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9/_-]{0,127}$`)
)

func (c Config) Validate() error {
	if c.APIVersion != Version {
		return fmt.Errorf("apiVersion must be %q", Version)
	}
	if !deploymentName.MatchString(c.Metadata.Name) || c.Metadata.Name[len(c.Metadata.Name)-1] == '-' {
		return errors.New("metadata.name must be a lowercase DNS label of at most 40 characters")
	}
	if c.Deployment.Runtime != "compose" || c.Deployment.Location != "local" {
		return errors.New("configuration supports only local Compose deployment")
	}
	if err := validateInventory(c.Inventory); err != nil {
		return err
	}
	if err := validatePlacement(c.Placement, c.Inventory, c.DatabaseEngine()); err != nil {
		return err
	}
	if err := validateNetworking(c.Networking, c.Inventory); err != nil {
		return err
	}
	if err := validateDatabase(c.Database); err != nil {
		return err
	}
	if err := validateBackup(c.Backup); err != nil {
		return err
	}
	if err := validateUpdates(c.Updates); err != nil {
		return err
	}
	return validateNotifications(c.Notifications)
}

func validateNetworking(n Networking, inv *Inventory) error {
	if n.Local != nil && n.Local.Hostname != "" {
		if !validHostname(n.Local.Hostname) {
			return errors.New("networking.local.hostname must be a valid DNS hostname")
		}
	}
	if err := validateRemote(n.Remote, n.Local); err != nil {
		return err
	}
	if err := validateMultihost(n.Multihost, inv); err != nil {
		return err
	}
	if n.PrivateCIDR != nil {
		if _, err := networking.ParseOwnedCIDR(*n.PrivateCIDR); err != nil {
			return err
		}
	}
	if n.LANAddress != nil {
		address, err := netip.ParseAddr(*n.LANAddress)
		if err != nil || !address.Is4() || !address.IsPrivate() ||
			address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
			return errors.New("lanAddress must be a private LAN IPv4 address")
		}
	}
	return nil
}

func validateRemote(r Remote, local *LocalNet) error {
	if r.Enabled && r.Provider == "" {
		return errors.New("remote access requires a configured provider")
	}
	if r.Provider == "" {
		if r.Hostname != "" || r.TunnelID != "" || r.AccountID != "" || r.ZoneID != "" ||
			r.CredentialsFile != "" || r.TokenFile != "" || r.APITokenFile != "" || r.ExternalVerify {
			return errors.New("remote provider settings require networking.remote.provider")
		}
		return nil
	}
	if r.Provider != "cloudflare" {
		return errors.New("remote provider must be cloudflare")
	}
	if !validHostname(r.Hostname) || strings.HasSuffix(r.Hostname, ".home.arpa") {
		return errors.New("remote hostname must be a valid public DNS hostname")
	}
	if local != nil && local.Hostname != "" && local.Hostname != r.Hostname {
		return errors.New("split-horizon local hostname must match remote hostname")
	}
	if !tunnelIDPattern.MatchString(r.TunnelID) {
		return errors.New("remote tunnelID must be a lowercase UUID")
	}
	if r.AccountID != "" && !hex32Pattern.MatchString(r.AccountID) {
		return errors.New("remote accountID must be a 32-character lowercase hex identifier")
	}
	if r.ZoneID != "" && !hex32Pattern.MatchString(r.ZoneID) {
		return errors.New("remote zoneID must be a 32-character lowercase hex identifier")
	}
	if r.CredentialsFile == "" && r.TokenFile == "" {
		return errors.New("remote cloudflare provider requires credentialsFile or tokenFile")
	}
	for _, ref := range []string{r.CredentialsFile, r.TokenFile, r.APITokenFile} {
		if ref != "" && !validSecretPath(ref) {
			return errors.New("remote credential reference must be a canonical absolute path")
		}
	}
	return nil
}

func validateDatabase(d *Database) error {
	if d == nil {
		return nil
	}
	switch d.Engine {
	case "sqlite":
		if d.PasswordFile != "" {
			return errors.New("sqlite database does not accept passwordFile")
		}
		return nil
	case "postgres":
		if d.PasswordFile != "" && !validSecretPath(d.PasswordFile) {
			return errors.New("database.passwordFile must be a canonical absolute path")
		}
		return nil
	default:
		return errors.New("database.engine must be sqlite or postgres")
	}
}

func validateBackup(b *Backup) error {
	if err := validateBackupPolicy(b); err != nil {
		return err
	}
	if b == nil || b.Remote == nil {
		return nil
	}
	r := b.Remote
	if r.Provider != "r2" && r.Provider != "s3" {
		return errors.New("backup.remote.provider must be r2 or s3")
	}
	if !endpointPattern.MatchString(r.Endpoint) {
		return errors.New("backup.remote.endpoint must be an HTTPS host URL")
	}
	if !bucketPattern.MatchString(r.Bucket) || strings.Contains(r.Bucket, "..") {
		return errors.New("backup.remote.bucket must be a valid S3 bucket name")
	}
	if r.Prefix != "" && (!prefixPattern.MatchString(r.Prefix) || strings.Contains(r.Prefix, "..") || strings.HasSuffix(r.Prefix, "/")) {
		return errors.New("backup.remote.prefix must be a clean relative object prefix")
	}
	if !validSecretPath(r.CredentialsFile) {
		return errors.New("backup.remote.credentialsFile must be a canonical absolute path")
	}
	if r.PasswordFile != "" && !validSecretPath(r.PasswordFile) {
		return errors.New("backup.remote.passwordFile must be a canonical absolute path")
	}
	return nil
}

func validHostname(host string) bool {
	return len(host) <= 253 && dnsHostnamePattern.MatchString(host)
}

func validSecretPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}
