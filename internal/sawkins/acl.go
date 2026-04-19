package sawkins

import (
	"net"
	"sawkins/internal/log"
	"strings"
)

type (
	aclEntry struct {
		network *net.IPNet
	}

	// ACL represents an IP access control list with allow/deny rules.
	ACL struct {
		allow    []aclEntry
		deny     []aclEntry
		isAllow  bool
		isDeny   bool
		defAllow bool
	}
)

// aclDefaultAllows maps the configured acl_default to the ACL default policy. An unset value is the
// documented default ("allow"), so a hand-built Config still admits peers.
func aclDefaultAllows(policy ACLDefault) bool {
	return policy != ACLDeny
}

// NewACL creates a new ACL with the given allow/deny rules and default policy.
func NewACL(allowIPs, denyIPs []string, defaultAllow bool) (*ACL, error) {
	a := &ACL{
		isAllow:  len(allowIPs) > 0,
		isDeny:   len(denyIPs) > 0,
		defAllow: defaultAllow,
	}

	for _, cidr := range allowIPs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}

		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, err
		}

		a.allow = append(a.allow, aclEntry{network: ipNet})
	}

	for _, cidr := range denyIPs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}

		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, err
		}

		a.deny = append(a.deny, aclEntry{network: ipNet})
	}

	if len(a.deny) > 0 && !a.defAllow {
		log.Warnf("deny rules with default-deny policy are redundant; all IPs are denied by default")
	}

	return a, nil
}

// Allow returns true if the textual IP is allowed by the ACL policy.
func (a *ACL) Allow(ipStr string) bool {
	return a.AllowIP(net.ParseIP(ipStr))
}

// AllowIP returns true if ip is allowed by the ACL policy. A non-empty allow list is a whitelist:
// an address outside it is denied regardless of the default policy. A deny match always wins.
func (a *ACL) AllowIP(ip net.IP) bool {
	if ip == nil {
		return a.defAllow
	}

	if a.isDeny {
		for _, entry := range a.deny {
			if entry.network.Contains(ip) {
				return false
			}
		}
	}

	if a.isAllow {
		for _, entry := range a.allow {
			if entry.network.Contains(ip) {
				return true
			}
		}

		return false
	}

	return a.defAllow
}
