package compose

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

type ServiceState struct {
	Name       string      `json:"Service"`
	State      string      `json:"State"`
	Health     string      `json:"Health"`
	Publishers []Publisher `json:"Publishers"`
}

type Publisher struct {
	URL           string `json:"URL"`
	TargetPort    int    `json:"TargetPort"`
	PublishedPort int    `json:"PublishedPort"`
	Protocol      string `json:"Protocol"`
}

type Observation struct {
	Services map[string]ServiceState
	Data     string
	CA       string
	Listener string
	HTTPS    string
	DNS      string
}

// Observe uses only local read operations and reports unverified checks as
// unknown. A running container alone is not proof that the vault is healthy.
func Observe(ctx context.Context, root string, address netip.Addr, hostname string, run Runner) (Observation, error) {
	result := Observation{Services: map[string]ServiceState{}, Data: "unknown", CA: "unknown", Listener: "unknown", HTTPS: "unknown", DNS: "unknown"}
	if err := validRoot(root); err != nil {
		return result, err
	}
	output, err := run(ctx, "docker", "compose", "--project-directory", root,
		"-f", filepath.Join(root, ComposeFile), "ps", "-a", "--format", "json")
	if err != nil {
		return result, fmt.Errorf("inspect owned Compose services: %w", err)
	}
	services, err := parseServices(output)
	if err != nil {
		return result, err
	}
	for _, service := range services {
		if service.Name == VaultService || service.Name == ProxyService ||
			service.Name == OriginService || service.Name == DBService || service.Name == TunnelService {
			result.Services[service.Name] = service
		}
	}
	if hasUnsafePorts(result.Services, address) {
		result.Listener = "unsafe"
	} else if proxy, ok := result.Services[ProxyService]; ok {
		published := publishedPorts(proxy.Publishers)
		result.Listener = "missing"
		if len(published) == 1 {
			port := published[0]
			if port.URL == address.String() && port.PublishedPort == 443 &&
				port.TargetPort == 8443 && port.Protocol == "tcp" {
				result.Listener = "verified"
			} else {
				result.Listener = "unsafe"
			}
		}
		if len(published) > 1 {
			result.Listener = "unsafe"
		}
	}
	if info, err := os.Lstat(filepath.Join(root, "data")); err == nil && info.IsDir() {
		result.Data = "present"
	} else if err == nil {
		result.Data = "unsafe"
	} else if os.IsNotExist(err) {
		result.Data = "missing"
	}
	caPath := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local", "root.crt")
	if info, err := os.Lstat(caPath); err == nil && info.Mode().IsRegular() {
		result.CA = "present"
	} else if err == nil {
		result.CA = "unsafe"
	} else if os.IsNotExist(err) {
		result.CA = "missing"
	}
	if result.CA == "present" && address.Is4() && hostnamePattern.MatchString(hostname) {
		if err := ProbeHTTPS(ctx, address, hostname, caPath); err != nil {
			result.HTTPS = "failed"
		} else {
			result.HTTPS = "verified"
		}
	}
	if hostnamePattern.MatchString(hostname) && address.Is4() {
		resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", hostname)
		if err == nil {
			if len(resolved) > 0 {
				result.DNS = "verified"
				for _, candidate := range resolved {
					if candidate.Unmap() != address {
						result.DNS = "mismatch"
						break
					}
				}
			} else {
				result.DNS = "mismatch"
			}
		} else {
			result.DNS = "failed"
		}
	}
	return result, nil
}

func hasUnsafePorts(services map[string]ServiceState, lanAddr netip.Addr) bool {
	for _, name := range []string{VaultService, DBService, TunnelService} {
		if svc, ok := services[name]; ok && len(publishedPorts(svc.Publishers)) != 0 {
			return true
		}
	}
	if orig, ok := services[OriginService]; ok {
		pub := publishedPorts(orig.Publishers)
		if len(pub) > 1 {
			return true
		}
		if len(pub) == 1 {
			p := pub[0]
			addr, err := netip.ParseAddr(p.URL)
			if err != nil || !IsPrivateLAN(addr) || addr == lanAddr ||
				p.PublishedPort != 8444 || p.TargetPort != 8444 || p.Protocol != "tcp" {
				return true
			}
		}
	}
	return false
}

func publishedPorts(publishers []Publisher) []Publisher {
	var published []Publisher
	for _, port := range publishers {
		if port.PublishedPort != 0 || port.URL != "" {
			published = append(published, port)
		}
	}
	return published
}

func parseServices(output []byte) ([]ServiceState, error) {
	var services []ServiceState
	trimmed := bytes.TrimSpace(output)
	if len(trimmed) == 0 {
		return services, nil
	}
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &services); err != nil {
			return nil, errors.New("Compose service observation is invalid")
		}
		return services, nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	for scanner.Scan() {
		var service ServiceState
		if err := json.Unmarshal(scanner.Bytes(), &service); err != nil {
			return nil, errors.New("Compose service observation is invalid")
		}
		services = append(services, service)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return services, nil
}

// ProbeHTTPS verifies the local hostname against Caddy's internal CA while
// dialing the approved LAN address directly. No WAN or external DNS is needed.
func ProbeHTTPS(ctx context.Context, address netip.Addr, hostname, caPath string) error {
	if !IsPrivateLAN(address) || !hostnamePattern.MatchString(hostname) {
		return errors.New("invalid local HTTPS target")
	}
	return verifyHTTPS(ctx, net.JoinHostPort(address.String(), "443"), hostname, caPath)
}

func verifyHTTPS(ctx context.Context, dialTarget, hostname, caPath string) error {
	root, err := os.ReadFile(caPath)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return errors.New("local CA certificate is invalid")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", dialTarget)
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 5 * time.Second}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+hostname+"/alive", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("local HTTPS health returned %d", response.StatusCode)
	}
	return nil
}
