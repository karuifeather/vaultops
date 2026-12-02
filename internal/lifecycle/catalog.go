// Package lifecycle implements safe updates, compatibility checks, and controlled removal.
package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"vaultops.local/foundation/internal/compose"
	"vaultops.local/foundation/internal/deployment"
)

var (
	imageRefPattern = regexp.MustCompile(`^[a-z0-9./_-]+@sha256:[a-f0-9]{64}$`)
	semverPattern   = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)
)

// Component identifies one pinned container artifact and its schema generation.
type Component struct {
	Image            string   `json:"image"`
	Version          string   `json:"version"`
	SchemaGeneration int      `json:"schemaGeneration"`
	Architectures    []string `json:"architectures,omitempty"`
}

// Catalog defines the pinned component set and compatibility metadata for a release.
type Catalog struct {
	Version     int       `json:"version"`
	Vaultwarden Component `json:"vaultwarden"`
	Caddy       Component `json:"caddy"`
	Restic      Component `json:"restic"`
	Postgres    Component `json:"postgres"`
	Cloudflared Component `json:"cloudflared"`
}

type ComponentChange struct {
	Component   string `json:"component"`
	FromVersion string `json:"fromVersion"`
	ToVersion   string `json:"toVersion"`
	FromDigest  string `json:"fromDigest"`
	ToDigest    string `json:"toDigest"`
	Kind        string `json:"kind"`
}

type CompatReport struct {
	Changes             []ComponentChange `json:"changes"`
	MajorOrSchemaChange bool              `json:"majorOrSchemaChange"`
	HasUpdates          bool              `json:"hasUpdates"`
}

// DefaultCatalog returns the pinned multi-arch OCI digests and versions for the current build.
func DefaultCatalog() Catalog {
	imgs, _ := compose.QualifiedImages()
	return Catalog{
		Version: 1,
		Vaultwarden: Component{
			Image:            imgs.Vaultwarden,
			Version:          "1.37.5",
			SchemaGeneration: 1,
			Architectures:    []string{"amd64", "arm64"},
		},
		Caddy: Component{
			Image:            imgs.Caddy,
			Version:          "2.11.9",
			SchemaGeneration: 1,
			Architectures:    []string{"amd64", "arm64"},
		},
		Restic: Component{
			Image:            imgs.Restic,
			Version:          "0.20.0",
			SchemaGeneration: 1,
			Architectures:    []string{"amd64", "arm64"},
		},
		Postgres: Component{
			Image:            imgs.Postgres,
			Version:          "17.12.0",
			SchemaGeneration: 17,
			Architectures:    []string{"amd64", "arm64"},
		},
		Cloudflared: Component{
			Image:            imgs.Cloudflared,
			Version:          "2026.11.2",
			SchemaGeneration: 1,
			Architectures:    []string{"amd64", "arm64"},
		},
	}
}

func (c Catalog) Validate() error {
	if c.Version != 1 {
		return errors.New("catalog version must be 1")
	}
	for name, comp := range map[string]Component{
		"vaultwarden": c.Vaultwarden,
		"caddy":       c.Caddy,
		"restic":      c.Restic,
		"postgres":    c.Postgres,
		"cloudflared": c.Cloudflared,
	} {
		if !imageRefPattern.MatchString(comp.Image) {
			return fmt.Errorf("catalog %s image must be digest-pinned", name)
		}
		if _, err := ParseSemver(comp.Version); err != nil {
			return fmt.Errorf("catalog %s version is invalid: %w", name, err)
		}
		if comp.SchemaGeneration < 1 {
			return fmt.Errorf("catalog %s schemaGeneration must be >= 1", name)
		}
		for _, a := range comp.Architectures {
			if a != "amd64" && a != "arm64" {
				return fmt.Errorf("catalog %s architecture %q is unsupported", name, a)
			}
		}
	}
	return nil
}

// ComponentArches returns supported Linux architectures per VaultOps placement role.
func (c Catalog) ComponentArches() map[string][]string {
	orDefault := func(arches []string) []string {
		if len(arches) > 0 {
			return arches
		}
		return []string{"amd64", "arm64"}
	}
	return map[string][]string{
		"vault":      orDefault(c.Vaultwarden.Architectures),
		"db":         orDefault(c.Postgres.Architectures),
		"proxy":      orDefault(c.Caddy.Architectures),
		"remote":     orDefault(c.Cloudflared.Architectures),
		"backup":     orDefault(c.Restic.Architectures),
		"monitoring": {"amd64", "arm64"},
	}
}

func (c Catalog) Images() compose.Images {
	return compose.Images{
		Vaultwarden: c.Vaultwarden.Image,
		Caddy:       c.Caddy.Image,
		Restic:      c.Restic.Image,
		Postgres:    c.Postgres.Image,
		Cloudflared: c.Cloudflared.Image,
	}
}

func LoadCatalog(path string) (Catalog, error) {
	var cat Catalog
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return cat, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return cat, errors.New("catalog file is unsafe or oversized")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return cat, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cat); err != nil {
		return cat, errors.New("catalog JSON is invalid")
	}
	if _, err := dec.Token(); err != io.EOF {
		return cat, errors.New("catalog JSON has trailing content")
	}
	return cat, cat.Validate()
}

func ParseSemver(v string) ([3]int, error) {
	m := semverPattern.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, errors.New("version must be X.Y.Z")
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, err
		}
		out[i] = n
	}
	return out, nil
}

func CompareSemver(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

// CheckCompatibility verifies digest pinning, prohibits blind downgrades, and flags major/schema transitions.
func CheckCompatibility(current, target Catalog, dbEngine string, hasRemote bool) (CompatReport, error) {
	if err := current.Validate(); err != nil {
		return CompatReport{}, fmt.Errorf("current catalog invalid: %w", err)
	}
	if err := target.Validate(); err != nil {
		return CompatReport{}, fmt.Errorf("target catalog invalid: %w", err)
	}
	type pair struct {
		name     string
		cur, tgt Component
		active   bool
	}
	items := []pair{
		{"vaultwarden", current.Vaultwarden, target.Vaultwarden, true},
		{"caddy", current.Caddy, target.Caddy, true},
		{"restic", current.Restic, target.Restic, true},
		{"postgres", current.Postgres, target.Postgres, dbEngine == "postgres"},
		{"cloudflared", current.Cloudflared, target.Cloudflared, hasRemote},
	}
	var report CompatReport
	for _, it := range items {
		if !it.active {
			continue
		}
		curV, _ := ParseSemver(it.cur.Version)
		tgtV, _ := ParseSemver(it.tgt.Version)
		cmp := CompareSemver(tgtV, curV)
		if cmp < 0 || it.tgt.SchemaGeneration < it.cur.SchemaGeneration {
			return CompatReport{}, fmt.Errorf("downgrade blocked for %s (%s gen %d -> %s gen %d): blind downgrade is prohibited; use data-aware recovery plan",
				it.name, it.cur.Version, it.cur.SchemaGeneration, it.tgt.Version, it.tgt.SchemaGeneration)
		}
		if cmp == 0 && it.cur.Image != it.tgt.Image {
			// Digest changed without version bump -> treat as patch digest update.
		}
		kind := "unchanged"
		if it.cur.Image != it.tgt.Image || cmp > 0 || it.tgt.SchemaGeneration != it.cur.SchemaGeneration {
			report.HasUpdates = true
			switch {
			case tgtV[0] > curV[0] || it.tgt.SchemaGeneration > it.cur.SchemaGeneration:
				kind = "major"
				report.MajorOrSchemaChange = true
			case tgtV[1] > curV[1]:
				kind = "minor"
			default:
				kind = "patch"
			}
		}
		report.Changes = append(report.Changes, ComponentChange{
			Component:   it.name,
			FromVersion: it.cur.Version,
			ToVersion:   it.tgt.Version,
			FromDigest:  digestOnly(it.cur.Image),
			ToDigest:    digestOnly(it.tgt.Image),
			Kind:        kind,
		})
	}
	return report, nil
}

func digestOnly(ref string) string {
	_, d, ok := strings.Cut(ref, "@")
	if ok {
		return d
	}
	return ref
}

func versionsPath(root string) string {
	return filepath.Join(deployment.StateDir(root), "versions.json")
}

// ReadCurrentCatalog loads persisted component versions or resolves defaults matching the deployment record.
func ReadCurrentCatalog(root string, rec deployment.Record) (Catalog, error) {
	if cat, err := LoadCatalog(versionsPath(root)); err == nil {
		return cat, nil
	}
	cat := DefaultCatalog()
	if rec.ImageDigest != "" && digestOnly(cat.Vaultwarden.Image) != rec.ImageDigest {
		cat.Vaultwarden.Image = "vaultwarden/server@" + rec.ImageDigest
	}
	if rec.ResticDigest != "" && digestOnly(cat.Restic.Image) != rec.ResticDigest {
		cat.Restic.Image = "ghcr.io/restic/restic@" + rec.ResticDigest
	}
	if rec.PostgresDigest != "" && digestOnly(cat.Postgres.Image) != rec.PostgresDigest {
		cat.Postgres.Image = "postgres@" + rec.PostgresDigest
	}
	if rec.CloudflaredDigest != "" && digestOnly(cat.Cloudflared.Image) != rec.CloudflaredDigest {
		cat.Cloudflared.Image = "cloudflare/cloudflared@" + rec.CloudflaredDigest
	}
	return cat, cat.Validate()
}
