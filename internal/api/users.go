// Package api implements the optional authenticated REST/OpenAPI management
// server sharing the VaultOps management engine with the CLI.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vaultops.local/foundation/internal/deployment"
)

const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"

	pbkdf2Iterations = 210000
	usersFile        = "api-users.json"
)

var validUsername = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,31}$`)

// UserRecord stores salted PBKDF2 password hashes and SHA-256 token hashes.
type UserRecord struct {
	Username     string    `json:"username"`
	Role         string    `json:"role"`
	Salt         string    `json:"salt"`
	Iterations   int       `json:"iterations"`
	PasswordHash string    `json:"passwordHash"`
	TokenHashes  []string  `json:"tokenHashes,omitempty"`
	Disabled     bool      `json:"disabled,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// UserSummary is the safe public view of an API user without credential hashes.
type UserSummary struct {
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	TokenCount int       `json:"tokenCount"`
	Disabled   bool      `json:"disabled,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

type userStore struct {
	Version int          `json:"version"`
	Users   []UserRecord `json:"users"`
}

// UsersPath returns the private API user store path under the deployment root.
func UsersPath(root string) string {
	return filepath.Join(deployment.StateDir(root), usersFile)
}

// UpsertUser creates or updates an operator account with a salted PBKDF2-HMAC-SHA256 hash.
func UpsertUser(root, username, role, password string, now time.Time) (UserSummary, error) {
	if !validUsername.MatchString(username) {
		return UserSummary{}, errors.New("username must match ^[a-z][a-z0-9._-]{1,31}$")
	}
	if !ValidRole(role) {
		return UserSummary{}, fmt.Errorf("invalid role %q (want viewer, operator, or admin)", role)
	}
	if len(password) < 12 {
		return UserSummary{}, errors.New("password must be at least 12 characters")
	}
	if err := deployment.PrepareRoot(root); err != nil {
		return UserSummary{}, err
	}
	store, err := loadUserStore(root)
	if err != nil && !os.IsNotExist(err) {
		return UserSummary{}, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return UserSummary{}, err
	}
	hash := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	utcNow := now.UTC()
	var updated UserRecord
	replaced := false
	for i, u := range store.Users {
		if u.Username == username {
			u.Role = role
			u.Salt = base64.RawStdEncoding.EncodeToString(salt)
			u.Iterations = pbkdf2Iterations
			u.PasswordHash = base64.RawStdEncoding.EncodeToString(hash)
			u.Disabled = false
			u.UpdatedAt = utcNow
			store.Users[i] = u
			updated = u
			replaced = true
			break
		}
	}
	if !replaced {
		updated = UserRecord{
			Username:     username,
			Role:         role,
			Salt:         base64.RawStdEncoding.EncodeToString(salt),
			Iterations:   pbkdf2Iterations,
			PasswordHash: base64.RawStdEncoding.EncodeToString(hash),
			CreatedAt:    utcNow,
			UpdatedAt:    utcNow,
		}
		store.Users = append(store.Users, updated)
	}
	store.Version = 1
	if err := writeUserStore(root, store); err != nil {
		return UserSummary{}, err
	}
	return summarize(updated), nil
}

// IssueUserToken generates a high-entropy bearer token and stores only its SHA-256 digest.
func IssueUserToken(root, username string, now time.Time) (string, error) {
	store, err := loadUserStore(root)
	if err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	plain := "vo_tok_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plain))
	digest := hex.EncodeToString(sum[:])

	found := false
	for i, u := range store.Users {
		if u.Username == username && !u.Disabled {
			u.TokenHashes = append(u.TokenHashes, digest)
			u.UpdatedAt = now.UTC()
			store.Users[i] = u
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("active user %q not found", username)
	}
	if err := writeUserStore(root, store); err != nil {
		return "", err
	}
	return plain, nil
}

// RevokeUser disables an API user account and clears its bearer tokens.
func RevokeUser(root, username string, now time.Time) error {
	store, err := loadUserStore(root)
	if err != nil {
		return err
	}
	for i, u := range store.Users {
		if u.Username == username {
			u.Disabled = true
			u.TokenHashes = nil
			u.UpdatedAt = now.UTC()
			store.Users[i] = u
			return writeUserStore(root, store)
		}
	}
	return fmt.Errorf("user %q not found", username)
}

// ListUsers returns public summaries of configured API users.
func ListUsers(root string) ([]UserSummary, error) {
	store, err := loadUserStore(root)
	if os.IsNotExist(err) {
		return []UserSummary{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]UserSummary, 0, len(store.Users))
	for _, u := range store.Users {
		out = append(out, summarize(u))
	}
	return out, nil
}

// AuthenticatePassword verifies username and password in constant time.
func AuthenticatePassword(root, username, password string) (UserSummary, bool) {
	store, err := loadUserStore(root)
	if err != nil {
		return UserSummary{}, false
	}
	for _, u := range store.Users {
		if u.Username != username || u.Disabled {
			continue
		}
		salt, err1 := base64.RawStdEncoding.DecodeString(u.Salt)
		expected, err2 := base64.RawStdEncoding.DecodeString(u.PasswordHash)
		if err1 != nil || err2 != nil || u.Iterations < 100000 {
			return UserSummary{}, false
		}
		actual := pbkdf2SHA256([]byte(password), salt, u.Iterations, len(expected))
		if subtle.ConstantTimeCompare(actual, expected) == 1 {
			return summarize(u), true
		}
		return UserSummary{}, false
	}
	return UserSummary{}, false
}

// AuthenticateToken verifies a bearer token against SHA-256 digests in constant time.
func AuthenticateToken(root, token string) (UserSummary, bool) {
	if !strings.HasPrefix(token, "vo_tok_") {
		return UserSummary{}, false
	}
	store, err := loadUserStore(root)
	if err != nil {
		return UserSummary{}, false
	}
	sum := sha256.Sum256([]byte(token))
	actual := hex.EncodeToString(sum[:])
	for _, u := range store.Users {
		if u.Disabled {
			continue
		}
		for _, h := range u.TokenHashes {
			if subtle.ConstantTimeCompare([]byte(actual), []byte(h)) == 1 {
				return summarize(u), true
			}
		}
	}
	return UserSummary{}, false
}
