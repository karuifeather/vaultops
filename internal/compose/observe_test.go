package compose

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestObserveServicesStorageAndListeners(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ComposeFile), []byte("services: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local", "root.crt")
	if err := os.MkdirAll(filepath.Dir(caPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte("invalid-pem"), 0600); err != nil {
		t.Fatal(err)
	}

	states := []ServiceState{
		{Name: VaultService, State: "running", Health: "healthy", Publishers: []Publisher{
			{URL: "", TargetPort: 80, PublishedPort: 0, Protocol: "tcp"},
		}},
		{Name: ProxyService, State: "running", Publishers: []Publisher{
			{URL: "", TargetPort: 80, PublishedPort: 0, Protocol: "tcp"},
			{URL: "", TargetPort: 443, PublishedPort: 0, Protocol: "tcp"},
			{URL: "192.168.7.10", TargetPort: 8443, PublishedPort: 443, Protocol: "tcp"},
		}},
	}
	run := func(context.Context, ...string) ([]byte, error) { return json.Marshal(states) }
	obs, err := Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa", run)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Listener != "verified" || obs.Data != "present" || obs.CA != "present" || obs.HTTPS != "failed" {
		t.Fatalf("unexpected observation: %+v", obs)
	}

	states[0].Publishers = []Publisher{{URL: "0.0.0.0", TargetPort: 80, PublishedPort: 8080, Protocol: "tcp"}}
	obs, err = Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa", run)
	if err != nil || obs.Listener != "unsafe" {
		t.Fatalf("vault publisher not flagged unsafe: %+v (%v)", obs, err)
	}

	states[0].Publishers = nil
	states[1].Publishers = []Publisher{{URL: "0.0.0.0", TargetPort: 8443, PublishedPort: 443, Protocol: "tcp"}}
	obs, err = Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa", run)
	if err != nil || obs.Listener != "unsafe" {
		t.Fatalf("wildcard proxy publisher not flagged unsafe: %+v (%v)", obs, err)
	}

	if err := os.RemoveAll(filepath.Join(root, "data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp", filepath.Join(root, "data")); err != nil {
		t.Fatal(err)
	}
	obs, err = Observe(context.Background(), root, netip.MustParseAddr("192.168.7.10"), "home.home.arpa", run)
	if err != nil || obs.Data != "unsafe" {
		t.Fatalf("symlink data dir not flagged unsafe: %+v (%v)", obs, err)
	}
}

func TestVerifyHTTPSWithInternalCA(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"home.home.arpa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	caPath := filepath.Join(t.TempDir(), "root.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil {
		t.Fatal(err)
	}

	status := http.StatusOK
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()

	addr := srv.Listener.Addr().(*net.TCPAddr).String()
	if err := verifyHTTPS(context.Background(), addr, "home.home.arpa", caPath); err != nil {
		t.Fatalf("trusted internal CA probe failed: %v", err)
	}
	if err := verifyHTTPS(context.Background(), addr, "other.home.arpa", caPath); err == nil {
		t.Fatal("mismatched hostname succeeded")
	}
	status = http.StatusBadGateway
	if err := verifyHTTPS(context.Background(), addr, "home.home.arpa", caPath); err == nil {
		t.Fatal("502 /alive response succeeded")
	}
	if err := ProbeHTTPS(context.Background(), netip.MustParseAddr("127.0.0.1"), "home.home.arpa", caPath); err == nil {
		t.Fatal("loopback address accepted by ProbeHTTPS")
	}
}
