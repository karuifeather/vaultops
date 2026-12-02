package management

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClientSetupAndCACertValidation(t *testing.T) {
	root := setupTestDeployment(t, false)
	caDir := filepath.Join(root, "caddy-data", "caddy", "pki", "authorities", "local")
	if err := os.MkdirAll(caDir, 0700); err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "VaultOps Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(caDir, "root.crt"), certPEM, 0644); err != nil {
		t.Fatal(err)
	}

	svc := NewService(root, "", Deps{})
	info := svc.ClientSetup()
	if !info.Deployed || !info.CAPresent || info.CASHA256 == "" || info.VaultURL != "https://vault.home.arpa" {
		t.Fatalf("unexpected ClientSetup: %+v", info)
	}

	// Refuse non-certificate PEM (e.g. private key placed at root.crt).
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(caDir, "root.crt"), keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ReadLocalCACert(); err == nil {
		t.Fatal("expected non-certificate PEM to be rejected")
	}
}
