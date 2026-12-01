package config

import (
	"errors"
	"regexp"
	"strings"
)

const (
	UpdatePolicyApproval   = "approval-required"
	UpdatePolicyManual     = "manual"
	UpdatePolicyUnattended = "unattended-patch"
)

var (
	calendarPattern  = regexp.MustCompile(`^[a-zA-Z0-9:*_,./ -]{1,64}$`)
	ntfyURLPattern   = regexp.MustCompile(`^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?(/.*)?$`)
	ntfyTopicPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	smtpHostPattern  = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	emailPattern     = regexp.MustCompile(`^[^\s@\x00\r\n]+@[^\s@\x00\r\n]+$`)
	smtpUserPattern  = regexp.MustCompile(`^[^\s\x00\r\n]{1,128}$`)
)

type Outbound struct {
	Updates        *bool `json:"updates,omitempty"`
	OffsiteBackups *bool `json:"offsiteBackups,omitempty"`
	Notifications  *bool `json:"notifications,omitempty"`
	Push           *bool `json:"push,omitempty"`
}

type OutboundPolicy struct {
	Updates        bool
	OffsiteBackups bool
	Notifications  bool
	Push           bool
}

type Retention struct {
	Hourly  *int `json:"hourly,omitempty"`
	Daily   *int `json:"daily,omitempty"`
	Weekly  *int `json:"weekly,omitempty"`
	Monthly *int `json:"monthly,omitempty"`
}

type RetentionPolicy struct {
	Hourly  int
	Daily   int
	Weekly  int
	Monthly int
}

type BackupVerification struct {
	Schedule string `json:"schedule,omitempty"`
}

type Updates struct {
	Policy string `json:"policy,omitempty"`
}

type Notifications struct {
	Ntfy *NtfyConfig `json:"ntfy,omitempty"`
	SMTP *SMTPConfig `json:"smtp,omitempty"`
}

type NtfyConfig struct {
	URL       string `json:"url"`
	Topic     string `json:"topic"`
	TokenFile string `json:"tokenFile,omitempty"`
}

type SMTPConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	From         string `json:"from"`
	To           string `json:"to"`
	Username     string `json:"username,omitempty"`
	PasswordFile string `json:"passwordFile,omitempty"`
	StartTLS     *bool  `json:"starttls,omitempty"`
}

func (c Config) EffectiveOutbound() OutboundPolicy {
	p := OutboundPolicy{Updates: true, OffsiteBackups: true, Notifications: false, Push: false}
	if c.Networking.Outbound == nil {
		return p
	}
	o := c.Networking.Outbound
	if o.Updates != nil {
		p.Updates = *o.Updates
	}
	if o.OffsiteBackups != nil {
		p.OffsiteBackups = *o.OffsiteBackups
	}
	if o.Notifications != nil {
		p.Notifications = *o.Notifications
	}
	if o.Push != nil {
		p.Push = *o.Push
	}
	return p
}

func (c Config) EffectiveRetention() RetentionPolicy {
	r := RetentionPolicy{Hourly: 24, Daily: 30, Weekly: 12, Monthly: 12}
	if c.Backup == nil || c.Backup.Retention == nil {
		return r
	}
	in := c.Backup.Retention
	if in.Hourly != nil {
		r.Hourly = *in.Hourly
	}
	if in.Daily != nil {
		r.Daily = *in.Daily
	}
	if in.Weekly != nil {
		r.Weekly = *in.Weekly
	}
	if in.Monthly != nil {
		r.Monthly = *in.Monthly
	}
	return r
}

func (c Config) EffectiveBackupSchedule() string {
	if c.Backup != nil && c.Backup.Schedule != "" {
		return c.Backup.Schedule
	}
	return "hourly"
}

func (c Config) EffectiveVerificationSchedule() string {
	if c.Backup != nil && c.Backup.Verification != nil && c.Backup.Verification.Schedule != "" {
		return c.Backup.Verification.Schedule
	}
	return "weekly"
}

func (c Config) EffectiveUpdatePolicy() string {
	if c.Updates != nil && c.Updates.Policy != "" {
		return c.Updates.Policy
	}
	return UpdatePolicyApproval
}

func validateBackupPolicy(b *Backup) error {
	if b == nil {
		return nil
	}
	if b.Schedule != "" && !calendarPattern.MatchString(b.Schedule) {
		return errors.New("backup.schedule contains unsupported characters")
	}
	if b.Verification != nil && b.Verification.Schedule != "" && !calendarPattern.MatchString(b.Verification.Schedule) {
		return errors.New("backup.verification.schedule contains unsupported characters")
	}
	if b.Retention == nil {
		return nil
	}
	r := b.Retention
	for _, item := range []struct {
		name string
		val  *int
		max  int
	}{
		{"hourly", r.Hourly, 8760},
		{"daily", r.Daily, 3650},
		{"weekly", r.Weekly, 520},
		{"monthly", r.Monthly, 240},
	} {
		if item.val != nil && (*item.val < 0 || *item.val > item.max) {
			return errors.New("backup.retention." + item.name + " is out of range")
		}
	}
	eff := (Config{Backup: b}).EffectiveRetention()
	if eff.Hourly+eff.Daily+eff.Weekly+eff.Monthly == 0 {
		return errors.New("backup.retention must retain at least one snapshot tier")
	}
	return nil
}

func validateUpdates(u *Updates) error {
	if u == nil || u.Policy == "" {
		return nil
	}
	switch u.Policy {
	case UpdatePolicyApproval, UpdatePolicyManual, UpdatePolicyUnattended:
		return nil
	default:
		return errors.New("updates.policy must be approval-required, manual, or unattended-patch")
	}
}

func validateNotifications(n *Notifications) error {
	if n == nil {
		return nil
	}
	if n.Ntfy != nil {
		if !ntfyURLPattern.MatchString(n.Ntfy.URL) || !ntfyTopicPattern.MatchString(n.Ntfy.Topic) {
			return errors.New("notifications.ntfy requires a valid HTTPS URL and topic")
		}
		if n.Ntfy.TokenFile != "" && !validSecretPath(n.Ntfy.TokenFile) {
			return errors.New("notifications.ntfy.tokenFile must be a canonical absolute path")
		}
	}
	if n.SMTP != nil {
		s := n.SMTP
		if !smtpHostPattern.MatchString(s.Host) || strings.Contains(s.Host, "..") || s.Port < 1 || s.Port > 65535 {
			return errors.New("notifications.smtp requires a valid host and port")
		}
		if !emailPattern.MatchString(s.From) || !emailPattern.MatchString(s.To) {
			return errors.New("notifications.smtp requires valid from and to addresses")
		}
		if s.Username != "" && !smtpUserPattern.MatchString(s.Username) {
			return errors.New("notifications.smtp.username is invalid")
		}
		if s.PasswordFile != "" && !validSecretPath(s.PasswordFile) {
			return errors.New("notifications.smtp.passwordFile must be a canonical absolute path")
		}
	}
	return nil
}
