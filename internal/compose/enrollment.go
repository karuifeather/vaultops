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
	if !client.Is4() || !policy.Spec.LAN.Contains(client) ||
		client == policy.Spec.LANAddress || client.IsUnspecified() || client.IsMulticast() {
		return "", errors.New("enrollment client must be a distinct address on the recorded LAN")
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
`, Hostname(policy.Spec.Name), client, policy.VaultApp, networkpolicy.AppPort), nil
}

func BaseCaddy(policy networkpolicy.Policy) string {
	return fmt.Sprintf(`{
    admin off
}
https://%s:8443 {
    tls internal
    reverse_proxy %s:%d
}
`, Hostname(policy.Spec.Name), policy.VaultApp, networkpolicy.AppPort)
}
