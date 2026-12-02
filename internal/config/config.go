// Package config owns the versioned, local deployment input contract.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"syscall"
)

const Version = "vaultops.io/v1alpha1"
const maxBytes = 1 << 20

var deploymentName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

type Config struct {
	APIVersion    string         `json:"apiVersion"`
	Metadata      Metadata       `json:"metadata"`
	Deployment    Deployment     `json:"deployment"`
	Inventory     *Inventory     `json:"inventory,omitempty"`
	Placement     *Placement     `json:"placement,omitempty"`
	Networking    Networking     `json:"networking,omitempty"`
	Database      *Database      `json:"database,omitempty"`
	Backup        *Backup        `json:"backup,omitempty"`
	Updates       *Updates       `json:"updates,omitempty"`
	Notifications *Notifications `json:"notifications,omitempty"`
}

type Metadata struct {
	Name string `json:"name"`
}

type Deployment struct {
	Runtime  string `json:"runtime"`
	Location string `json:"location"`
}

type Networking struct {
	Remote      Remote        `json:"remote,omitempty"`
	Outbound    *Outbound     `json:"outbound,omitempty"`
	Local       *LocalNet     `json:"local,omitempty"`
	Multihost   *MultihostNet `json:"multihost,omitempty"`
	PrivateCIDR *string       `json:"privateCIDR,omitempty"`
	LANAddress  *string       `json:"lanAddress,omitempty"`
}

type LocalNet struct {
	Hostname               string `json:"hostname,omitempty"`
	RequireWANIndependence *bool  `json:"requireWanIndependence,omitempty"`
}

type Remote struct {
	Enabled         bool   `json:"enabled"`
	Provider        string `json:"provider,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	TunnelID        string `json:"tunnelID,omitempty"`
	AccountID       string `json:"accountID,omitempty"`
	ZoneID          string `json:"zoneID,omitempty"`
	CredentialsFile string `json:"credentialsFile,omitempty"`
	TokenFile       string `json:"tokenFile,omitempty"`
	APITokenFile    string `json:"apiTokenFile,omitempty"`
	ExternalVerify  bool   `json:"externalVerify,omitempty"`
}

type Database struct {
	Engine       string `json:"engine"`
	PasswordFile string `json:"passwordFile,omitempty"`
}

type Backup struct {
	Schedule     string              `json:"schedule,omitempty"`
	Retention    *Retention          `json:"retention,omitempty"`
	Verification *BackupVerification `json:"verification,omitempty"`
	Remote       *RemoteBackup       `json:"remote,omitempty"`
}

type RemoteBackup struct {
	Provider        string `json:"provider"`
	Endpoint        string `json:"endpoint"`
	Bucket          string `json:"bucket"`
	Prefix          string `json:"prefix,omitempty"`
	CredentialsFile string `json:"credentialsFile"`
	PasswordFile    string `json:"passwordFile,omitempty"`
}

func NewLocal(name string) (Config, error) {
	return NewLocalWithNetworking(name, "", "")
}

// NewLocalWithNetworking returns a validated local Compose config with optional LAN IP and private CIDR.
func NewLocalWithNetworking(name, lanAddress, privateCIDR string) (Config, error) {
	c := Config{
		APIVersion: Version,
		Metadata:   Metadata{Name: name},
		Deployment: Deployment{Runtime: "compose", Location: "local"},
	}
	if lanAddress != "" {
		addr := lanAddress
		c.Networking.LANAddress = &addr
	}
	if privateCIDR != "" {
		cidr := privateCIDR
		c.Networking.PrivateCIDR = &cidr
	}
	return c, c.Validate()
}

// EffectiveHostname returns the configured split-horizon/local hostname or the default .home.arpa name.
func (c Config) EffectiveHostname() string {
	if c.Networking.Local != nil && c.Networking.Local.Hostname != "" {
		return c.Networking.Local.Hostname
	}
	if c.Networking.Remote.Hostname != "" {
		return c.Networking.Remote.Hostname
	}
	return c.Metadata.Name + ".home.arpa"
}

// DatabaseEngine returns "sqlite" or "postgres".
func (c Config) DatabaseEngine() string {
	if c.Database != nil && c.Database.Engine != "" {
		return c.Database.Engine
	}
	return "sqlite"
}

// HasRemoteProvider reports whether a remote ingress adapter is configured.
func (c Config) HasRemoteProvider() bool {
	return c.Networking.Remote.Provider != ""
}

// Digest returns the canonical SHA-256 digest of the validated configuration.
func (c Config) Digest() ([32]byte, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

func Read(path string) (Config, error) {
	var c Config
	// Linux is the supported host. O_NOFOLLOW closes the final-component symlink race,
	// and O_NONBLOCK keeps a special file from blocking before type validation.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return c, err
	}
	if !info.Mode().IsRegular() {
		return c, errors.New("configuration must be a regular file, not a link or special file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return c, err
	}
	if len(data) > maxBytes {
		return c, errors.New("configuration exceeds 1 MiB")
	}
	if err := checkUniqueKeys(json.NewDecoder(bytes.NewReader(data))); err != nil {
		return c, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return c, errors.New("configuration contains an unknown field, invalid type or malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return c, errors.New("configuration must contain exactly one JSON object")
	}
	return c, c.Validate()
}

// checkUniqueKeys rejects ambiguous JSON at every nesting level before struct decoding.
func checkUniqueKeys(decoder *json.Decoder) error {
	if err := walkValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("configuration must contain exactly one JSON object")
	}
	return nil
}

func walkValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return errors.New("invalid JSON")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		if token == nil {
			return errors.New("null is not allowed in configuration")
		}
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return errors.New("invalid JSON key")
			}
			key := keyToken.(string)
			if seen[key] {
				return errors.New("duplicate JSON key")
			}
			seen[key] = true
			if err := walkValue(decoder); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := walkValue(decoder); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	if _, err := decoder.Token(); err != nil {
		return errors.New("invalid JSON close delimiter")
	}
	return nil
}
