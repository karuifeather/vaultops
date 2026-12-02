package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"vaultops.local/foundation/internal/config"
	"vaultops.local/foundation/internal/inventory"
)

// AgentClient communicates with a scoped vaultops-agent over TLS 1.3 mutual TLS.
type AgentClient struct {
	NodeID   string
	Endpoint string
	Client   *http.Client
}

func NewAgentClient(nodeID string, cfg config.NodeAgent) (*AgentClient, error) {
	if cfg.Endpoint == "" || cfg.CAFile == "" || cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, errors.New("agent client requires endpoint, caFile, certFile, and keyFile")
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid agent CA certificate")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
	}
	return &AgentClient{
		NodeID:   nodeID,
		Endpoint: cfg.Endpoint,
		Client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	}, nil
}

func (c *AgentClient) Inspect(ctx context.Context) (inventory.HostFacts, error) {
	var facts inventory.HostFacts
	if err := c.doJSON(ctx, http.MethodGet, "/v1/inspect", nil, &facts); err != nil {
		return facts, err
	}
	return facts, nil
}

func (c *AgentClient) ApplyBundle(ctx context.Context, bundle NodeBundle) error {
	if err := bundle.Validate(); err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/v1/apply-bundle", bundle, nil)
}

func (c *AgentClient) Observe(ctx context.Context, deploymentName, root string) (NodeHealth, error) {
	var h NodeHealth
	q := url.Values{}
	q.Set("name", deploymentName)
	q.Set("root", root)
	if err := c.doJSON(ctx, http.MethodGet, "/v1/health?"+q.Encode(), nil, &h); err != nil {
		return h, err
	}
	return h, nil
}

func (c *AgentClient) RemoveOwned(ctx context.Context, deploymentName, root string) error {
	req := struct {
		DeploymentName string `json:"deploymentName"`
		Root           string `json:"root"`
	}{DeploymentName: deploymentName, Root: root}
	return c.doJSON(ctx, http.MethodPost, "/v1/remove", req, nil)
}

func (c *AgentClient) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("agent %s returned HTTP %d: %s", c.NodeID, resp.StatusCode, string(bytes.TrimSpace(data)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return errors.New("agent response JSON is invalid")
		}
	}
	return nil
}
