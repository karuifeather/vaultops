// Package cloudflare implements the Cloudflare Tunnel and split-horizon DNS adapter.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/access"
)

const defaultAPIBase = "https://api.cloudflare.com/client/v4"

type Options struct {
	Hostname       string
	TunnelID       string
	AccountID      string
	ZoneID         string
	APITokenFile   string
	ExternalVerify bool
	APIBase        string
	HTTPClient     *http.Client
}

type Adapter struct {
	opts Options
}

func NewAdapter(opts Options) Adapter {
	if opts.APIBase == "" {
		opts.APIBase = defaultAPIBase
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 8 * time.Second}
	}
	return Adapter{opts: opts}
}

// RenderConfig produces a locked-down cloudflared ingress configuration
// pointing strictly to the remote-only Caddy origin listener.
func RenderConfig(tunnelID, hostname string, proxyOrigin netip.Addr, port int) (string, error) {
	if tunnelID == "" || hostname == "" || !proxyOrigin.Is4() || port <= 0 {
		return "", errors.New("invalid cloudflared configuration parameters")
	}
	return fmt.Sprintf(`tunnel: %s
credentials-file: /etc/cloudflared/credentials.json
no-autoupdate: true
ingress:
  - hostname: %s
    service: http://%s:%d
    originRequest:
      httpHostHeader: %s
  - service: http_status:404
`, tunnelID, hostname, proxyOrigin, port, hostname), nil
}

func (a Adapter) ReconcileEnable(ctx context.Context) error {
	if a.opts.APITokenFile == "" {
		return nil
	}
	token, err := readTokenFile(a.opts.APITokenFile)
	if err != nil {
		return err
	}
	if a.opts.AccountID != "" {
		if err := a.verifyTunnel(ctx, token); err != nil {
			return err
		}
	}
	if a.opts.ZoneID != "" {
		if err := a.ensureSplitHorizonCNAME(ctx, token); err != nil {
			return err
		}
	}
	return nil
}

func (a Adapter) VerifyExternal(ctx context.Context, expectReachable bool) (string, error) {
	if !a.opts.ExternalVerify || a.opts.Hostname == "" {
		return access.ExternalUnverified, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.opts.Hostname+"/alive", nil)
	if err != nil {
		return access.ExternalUnverified, err
	}
	resp, err := a.opts.HTTPClient.Do(req)
	if err != nil {
		if expectReachable {
			return access.ExternalFailed, fmt.Errorf("external HTTPS check failed: %w", err)
		}
		return access.ExternalUnverified, nil
	}
	defer resp.Body.Close()
	if expectReachable {
		if resp.StatusCode == http.StatusOK {
			return access.ExternalVerified, nil
		}
		return access.ExternalFailed, fmt.Errorf("external HTTPS returned status %d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK {
		return access.ExternalFailed, errors.New("vault remains externally reachable on managed hostname after disable")
	}
	return access.ExternalVerified, nil
}

func (a Adapter) verifyTunnel(ctx context.Context, token string) error {
	url := fmt.Sprintf("%s/accounts/%s/cfd_tunnel/%s", strings.TrimRight(a.opts.APIBase, "/"), a.opts.AccountID, a.opts.TunnelID)
	var out struct {
		Success bool `json:"success"`
		Result  struct {
			DeletedAt *string `json:"deleted_at"`
		} `json:"result"`
	}
	if err := a.apiDo(ctx, http.MethodGet, url, token, nil, &out); err != nil {
		return err
	}
	if !out.Success || out.Result.DeletedAt != nil {
		return errors.New("Cloudflare tunnel is missing or deleted")
	}
	return nil
}

func (a Adapter) ensureSplitHorizonCNAME(ctx context.Context, token string) error {
	base := strings.TrimRight(a.opts.APIBase, "/")
	listURL := fmt.Sprintf("%s/zones/%s/dns_records?type=CNAME&name=%s", base, a.opts.ZoneID, a.opts.Hostname)
	var listResp struct {
		Success bool `json:"success"`
		Result  []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
			Proxied bool   `json:"proxied"`
		} `json:"result"`
	}
	if err := a.apiDo(ctx, http.MethodGet, listURL, token, nil, &listResp); err != nil {
		return err
	}
	if !listResp.Success {
		return errors.New("Cloudflare DNS lookup failed")
	}
	target := a.opts.TunnelID + ".cfargotunnel.com"
	body := map[string]any{
		"type": "CNAME", "name": a.opts.Hostname, "content": target, "ttl": 1, "proxied": true,
	}
	if len(listResp.Result) == 0 {
		createURL := fmt.Sprintf("%s/zones/%s/dns_records", base, a.opts.ZoneID)
		var res struct{ Success bool }
		if err := a.apiDo(ctx, http.MethodPost, createURL, token, body, &res); err != nil || !res.Success {
			return errors.New("Cloudflare DNS CNAME creation failed")
		}
		return nil
	}
	rec := listResp.Result[0]
	if rec.Content == target && rec.Proxied {
		return nil
	}
	updateURL := fmt.Sprintf("%s/zones/%s/dns_records/%s", base, a.opts.ZoneID, rec.ID)
	var res struct{ Success bool }
	if err := a.apiDo(ctx, http.MethodPut, updateURL, token, body, &res); err != nil || !res.Success {
		return errors.New("Cloudflare DNS CNAME update failed")
	}
	return nil
}

func (a Adapter) apiDo(ctx context.Context, method, url, token string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.opts.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare API request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Cloudflare API returned HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func readTokenFile(path string) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("Cloudflare API token file unreadable")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return "", errors.New("Cloudflare API token file must be private (0600)")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("Cloudflare API token file is empty")
	}
	return tok, nil
}
