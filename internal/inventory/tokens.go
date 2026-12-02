package inventory

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

const (
	tokensFile  = "enrollment-tokens.json"
	revokedFile = "revoked.json"
)

type TokenRecord struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"nodeID"`
	Hash      string    `json:"hash"`
	ExpiresAt time.Time `json:"expiresAt"`
	Used      bool      `json:"used"`
	Revoked   bool      `json:"revoked"`
}

type RevokedNode struct {
	NodeID     string    `json:"nodeID"`
	CertSerial string    `json:"certSerial,omitempty"`
	RevokedAt  time.Time `json:"revokedAt"`
	Reason     string    `json:"reason"`
}

// CreateToken issues a single-use expiring enrollment token; only its SHA-256 hash is stored.
func CreateToken(root, nodeID string, ttl time.Duration, now time.Time) (string, TokenRecord, error) {
	if nodeID == "" || ttl <= 0 || ttl > 24*time.Hour {
		return "", TokenRecord{}, errors.New("token requires a node id and positive TTL <= 24h")
	}
	if err := deployment.PrepareRoot(root); err != nil {
		return "", TokenRecord{}, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", TokenRecord{}, err
	}
	plaintext := hex.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(plaintext))
	rec := TokenRecord{
		ID:        hex.EncodeToString(raw[:6]),
		NodeID:    nodeID,
		Hash:      hex.EncodeToString(sum[:]),
		ExpiresAt: now.UTC().Add(ttl),
	}
	tokens, err := loadTokens(root)
	if err != nil {
		return "", TokenRecord{}, err
	}
	tokens = append(tokens, rec)
	if err := writePrivateJSON(filepath.Join(deployment.StateDir(root), tokensFile), tokens); err != nil {
		return "", TokenRecord{}, err
	}
	return plaintext, rec, nil
}

// ConsumeToken validates and atomically marks a single-use enrollment token consumed.
func ConsumeToken(root, nodeID, plaintext string, now time.Time) error {
	if nodeID == "" || plaintext == "" {
		return errors.New("enrollment token and node id are required")
	}
	revoked, err := IsRevoked(root, nodeID, "")
	if err != nil {
		return err
	}
	if revoked {
		return fmt.Errorf("node %q is revoked; clear revocation explicitly before re-enrolling", nodeID)
	}
	tokens, err := loadTokens(root)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(plaintext))
	wantHash := hex.EncodeToString(sum[:])
	for i := range tokens {
		if tokens[i].NodeID != nodeID {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(tokens[i].Hash), []byte(wantHash)) != 1 {
			continue
		}
		if tokens[i].Revoked {
			return errors.New("enrollment token has been revoked")
		}
		if tokens[i].Used {
			return errors.New("enrollment token has already been used")
		}
		if !now.UTC().Before(tokens[i].ExpiresAt) {
			return errors.New("enrollment token has expired")
		}
		tokens[i].Used = true
		return writePrivateJSON(filepath.Join(deployment.StateDir(root), tokensFile), tokens)
	}
	return errors.New("enrollment token is invalid for this node")
}

// RevokeNode marks a node and its certificate serial revoked and invalidates unused tokens.
func RevokeNode(root, nodeID, reason string, now time.Time) error {
	if nodeID == "" {
		return errors.New("node id is required")
	}
	st, err := LoadInventory(root)
	if err != nil {
		return err
	}
	var serial string
	if rec, idx, ok := st.Find(nodeID); ok {
		serial = rec.AgentCertSerial
		st.Nodes[idx].Status = StatusRevoked
		if err := SaveInventory(root, st); err != nil {
			return err
		}
	}
	revokedList, err := loadRevoked(root)
	if err != nil {
		return err
	}
	revokedList = append(revokedList, RevokedNode{
		NodeID:     nodeID,
		CertSerial: serial,
		RevokedAt:  now.UTC(),
		Reason:     reason,
	})
	if err := writePrivateJSON(filepath.Join(deployment.StateDir(root), revokedFile), revokedList); err != nil {
		return err
	}
	tokens, err := loadTokens(root)
	if err != nil {
		return err
	}
	for i := range tokens {
		if tokens[i].NodeID == nodeID && !tokens[i].Used {
			tokens[i].Revoked = true
		}
	}
	return writePrivateJSON(filepath.Join(deployment.StateDir(root), tokensFile), tokens)
}

func IsRevoked(root, nodeID, certSerial string) (bool, error) {
	list, err := loadRevoked(root)
	if err != nil {
		return false, err
	}
	for _, r := range list {
		if (nodeID != "" && r.NodeID == nodeID) || (certSerial != "" && r.CertSerial == certSerial) {
			return true, nil
		}
	}
	return false, nil
}

func loadTokens(root string) ([]TokenRecord, error) {
	data, err := readPrivateFile(filepath.Join(deployment.StateDir(root), tokensFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []TokenRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, errors.New("enrollment token state is invalid")
	}
	return out, nil
}

func loadRevoked(root string) ([]RevokedNode, error) {
	data, err := readPrivateFile(filepath.Join(deployment.StateDir(root), revokedFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []RevokedNode
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, errors.New("revocation state is invalid")
	}
	return out, nil
}
