package compose

import (
	"errors"
	"fmt"
	"net/netip"

	"vaultops.local/foundation/internal/networkpolicy"
)

// EnrollmentCaddy allows registration only from one specified LAN IPv4
// client while the bounded signup window is open. Normal routes are retained.
func EnrollmentCaddy(policy networkpolicy.Policy, client netip.Addr) (string, error) {
	return EnrollmentCaddyWithOptions(policy, client, Hostname(policy.Spec.Name), policy.Spec.HasRemote)
}

// EnrollmentCaddyWithOptions renders enrollment Caddyfile for the LAN proxy.
func EnrollmentCaddyWithOptions(policy networkpolicy.Policy, client netip.Addr, hostname string, _ bool) (string, error) {
	if !client.Is4() || !policy.Spec.LAN.Contains(client) ||
		client == policy.Spec.LANAddress || client.IsUnspecified() || client.IsMulticast() {
		return "", errors.New("enrollment client must be a distinct address on the recorded LAN")
	}
	if !hostnamePattern.MatchString(hostname) {
		return "", errors.New("enrollment hostname is invalid")
	}
	return fmt.Sprintf(`{
    admin off
}
https://%s:8443 {
    tls internal
    @registrationDenied {
        path /api/accounts/register* /identity/accounts/register*
        not remote_ip %s
    }
    respond @registrationDenied 403
    reverse_proxy %s:%d
}
`, hostname, client, policy.VaultApp, networkpolicy.AppPort), nil
}

func BaseCaddy(policy networkpolicy.Policy) string {
	return BaseCaddyWithOptions(policy, Hostname(policy.Spec.Name), false)
}

func BaseCaddyWithOptions(policy networkpolicy.Policy, hostname string, _ bool) string {
	return fmt.Sprintf(`{
    admin off
}
https://%s:8443 {
    tls internal
    reverse_proxy %s:%d
}
`, hostname, policy.VaultApp, networkpolicy.AppPort)
}

// OriginCaddy renders the dedicated remote-only Caddy listener (:8444) with /admin* blocked.
func OriginCaddy(policy networkpolicy.Policy, hostname string) string {
	return fmt.Sprintf(`{
    admin off
}
http://%s:%d {
    respond /admin* 403
    reverse_proxy %s:%d
}
`, hostname, networkpolicy.RemoteOriginPort, policy.VaultApp, networkpolicy.AppPort)
}
