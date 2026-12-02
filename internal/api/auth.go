package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "vaultops_session"
	csrfHeaderName    = "X-CSRF-Token"
	sessionLifetime   = 8 * time.Hour
	sessionIdle       = 2 * time.Hour
	maxLoginFailures  = 5
	lockoutDuration   = 5 * time.Minute
)

type session struct {
	ID        string
	CSRFToken string
	Username  string
	Role      string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
}

type authFailure struct {
	Count     int
	LockUntil time.Time
}

type sessionManager struct {
	mu       sync.Mutex
	sessions map[string]*session
	failures map[string]authFailure
	now      func() time.Time
	secure   bool
}

func newSessionManager(secure bool, now func() time.Time) *sessionManager {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &sessionManager{
		sessions: map[string]*session{},
		failures: map[string]authFailure{},
		now:      now,
		secure:   secure,
	}
}

func (m *sessionManager) isLocked(username string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.failures[username]
	if !ok {
		return false
	}
	if m.now().Before(f.LockUntil) {
		return true
	}
	if f.Count >= maxLoginFailures {
		delete(m.failures, username)
	}
	return false
}

func (m *sessionManager) recordFailure(username string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.failures[username]
	f.Count++
	if f.Count >= maxLoginFailures {
		f.LockUntil = m.now().Add(lockoutDuration)
	}
	m.failures[username] = f
}

func (m *sessionManager) clearFailures(username string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failures, username)
}

func (m *sessionManager) create(username, role string) (*session, error) {
	id, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	now := m.now()
	s := &session{
		ID:        id,
		CSRFToken: csrf,
		Username:  username,
		Role:      role,
		CreatedAt: now,
		LastSeen:  now,
		ExpiresAt: now.Add(sessionLifetime),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked(now)
	m.sessions[id] = s
	return s, nil
}

func (m *sessionManager) get(id string) (*session, bool) {
	if id == "" {
		return nil, false
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, false
	}
	if now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > sessionIdle {
		delete(m.sessions, id)
		return nil, false
	}
	s.LastSeen = now
	cp := *s
	return &cp, true
}

func (m *sessionManager) delete(id string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

func (m *sessionManager) setCookie(w http.ResponseWriter, s *session) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionLifetime.Seconds()),
	})
}

func (m *sessionManager) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (m *sessionManager) purgeExpiredLocked(now time.Time) {
	for id, s := range m.sessions {
		if now.After(s.ExpiresAt) || now.Sub(s.LastSeen) > sessionIdle {
			delete(m.sessions, id)
		}
	}
}

func randomToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func verifyCSRFAndOrigin(r *http.Request, sess *session) bool {
	got := r.Header.Get(csrfHeaderName)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) != 1 {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if !sameHostOrigin(origin, r.Host) {
			return false
		}
	} else if ref := r.Header.Get("Referer"); ref != "" {
		if !sameHostOrigin(ref, r.Host) {
			return false
		}
	}
	return true
}

func sameHostOrigin(rawURL, reqHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}
