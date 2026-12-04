package main

import (
	"fmt"
	"net"
	"net/netip"

	"go4.org/netipx"
)

// Routes are installed on the utun only for addresses outside the bypass set.
// macOS then uses its existing routes and DNS configuration for LAN traffic.
func routesWithLANBypass(ipv6 bool, onLink []netip.Prefix) ([]string, error) {
	var routes netipx.IPSetBuilder
	routes.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	if ipv6 {
		routes.AddPrefix(netip.MustParsePrefix("::/0"))
	}
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
		"::/8", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		routes.RemovePrefix(netip.MustParsePrefix(cidr))
	}
	for _, prefix := range onLink {
		// A default route is not a directly attached subnet.
		if prefix.Bits() > 0 {
			routes.RemovePrefix(prefix)
		}
	}
	set, err := routes.IPSet()
	if err != nil {
		return nil, err
	}
	prefixes := set.Prefixes()
	result := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		result = append(result, prefix.String())
	}
	return result, nil
}

func attachedNetworks() ([]netip.Prefix, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("read local networks on %s: %w", iface.Name, err)
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				return nil, fmt.Errorf("read local network on %s: %w", iface.Name, err)
			}
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	return prefixes, nil
}
