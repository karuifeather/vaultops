package observability

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"strings"
	"syscall"
	"time"

	"vaultops.local/foundation/internal/config"
)

type NotifyResult struct {
	LocalRecorded bool   `json:"localRecorded"`
	Outbound      string `json:"outbound"`
	Error         string `json:"error,omitempty"`
}

type Dispatcher struct {
	HTTPClient *http.Client
	SMTPSend   func(addr string, auth smtp.Auth, from string, to []string, msg []byte, starttls bool, host string) error
	Now        func() time.Time
	Cooldown   time.Duration
}

// Dispatch persists the sanitized event locally and optionally sends a redacted alert via ntfy/SMTP
// only when networking.outbound.notifications is enabled. Outbound failures never hide local events.
func (d Dispatcher) Dispatch(ctx context.Context, root string, cfg config.Config, ev Event, bypassCooldown bool) NotifyResult {
	now := time.Now().UTC()
	if d.Now != nil {
		now = d.Now().UTC()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	ev.Summary = RedactSingleLine(ev.Summary)
	ev.Detail = RedactSingleLine(ev.Detail)
	res := NotifyResult{Outbound: "none"}
	if err := RecordEvent(root, ev); err == nil {
		res.LocalRecorded = true
	} else {
		res.Error = RedactSingleLine(err.Error())
	}
	if !cfg.EffectiveOutbound().Notifications {
		res.Outbound = "suppressed-by-outbound-policy"
		return res
	}
	if cfg.Notifications == nil || (cfg.Notifications.Ntfy == nil && cfg.Notifications.SMTP == nil) {
		res.Outbound = "unconfigured"
		return res
	}
	cooldown := d.Cooldown
	if cooldown == 0 {
		cooldown = time.Hour
	}
	key := ev.Category + ":" + ev.Severity + ":" + ev.Summary
	if !bypassCooldown && !AllowNotify(root, key, cooldown, now) {
		res.Outbound = "suppressed-by-cooldown"
		return res
	}
	title := fmt.Sprintf("[VaultOps %s] %s %s", cfg.Metadata.Name, ev.Severity, ev.Category)
	body := ev.Summary
	if ev.Detail != "" {
		body += "\n" + ev.Detail
	}
	var errs []string
	var sent []string
	if cfg.Notifications.Ntfy != nil {
		if err := d.sendNtfy(ctx, *cfg.Notifications.Ntfy, title, body, ev.Severity); err != nil {
			errs = append(errs, "ntfy: "+RedactSingleLine(err.Error()))
		} else {
			sent = append(sent, "ntfy")
		}
	}
	if cfg.Notifications.SMTP != nil {
		if err := d.sendSMTP(*cfg.Notifications.SMTP, title, body); err != nil {
			errs = append(errs, "smtp: "+RedactSingleLine(err.Error()))
		} else {
			sent = append(sent, "smtp")
		}
	}
	if len(errs) > 0 {
		res.Outbound = "failed"
		res.Error = strings.Join(errs, "; ")
		return res
	}
	res.Outbound = "sent:" + strings.Join(sent, ",")
	return res
}

func (d Dispatcher) sendNtfy(ctx context.Context, n config.NtfyConfig, title, body, severity string) error {
	endpoint := strings.TrimRight(n.URL, "/") + "/" + n.Topic
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", title)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if severity == SeverityCritical {
		req.Header.Set("Priority", "high")
	}
	if n.TokenFile != "" {
		token, err := readSecretFile(n.TokenFile)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := d.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (d Dispatcher) sendSMTP(s config.SMTPConfig, subject, body string) error {
	addr := net.JoinHostPort(s.Host, fmt.Sprintf("%d", s.Port))
	var auth smtp.Auth
	if s.PasswordFile != "" {
		pw, err := readSecretFile(s.PasswordFile)
		if err != nil {
			return err
		}
		user := s.Username
		if user == "" {
			user = s.From
		}
		auth = smtp.PlainAuth("", user, pw, s.Host)
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s.From, s.To, subject, body)
	starttls := s.StartTLS == nil || *s.StartTLS
	if d.SMTPSend != nil {
		return d.SMTPSend(addr, auth, s.From, []string{s.To}, []byte(msg), starttls, s.Host)
	}
	return sendSMTPMail(addr, auth, s.From, []string{s.To}, []byte(msg), starttls, s.Host)
}

func sendSMTPMail(addr string, auth smtp.Auth, from string, to []string, msg []byte, starttls bool, host string) error {
	c, err := smtp.Dial(addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if starttls {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not support STARTTLS")
		}
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func readSecretFile(path string) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("notification credential file unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return "", errors.New("notification credential file has unsafe permissions")
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", errors.New("notification credential file is empty")
	}
	return val, nil
}
