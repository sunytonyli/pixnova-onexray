package main

import (
	"net/netip"
	"testing"
)

func TestRoutesWithLANBypass(t *testing.T) {
	onLink := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.4/24").Masked(),
		netip.MustParsePrefix("2001:db8:1::4/64").Masked(),
		netip.MustParsePrefix("0.0.0.0/0"),
	}
	for _, ipv6 := range []bool{false, true} {
		routes, err := routesWithLANBypass(ipv6, onLink)
		if err != nil {
			t.Fatal(err)
		}
		var prefixes []netip.Prefix
		for _, route := range routes {
			prefixes = append(prefixes, netip.MustParsePrefix(route))
		}
		for _, check := range []struct {
			address  string
			captured bool
		}{
			{"8.8.8.8", true},
			{"203.0.113.77", true},
			{"198.18.0.1", true}, // Leave FakeDNS addresses available to Xray.
			{"10.20.30.40", false},
			{"172.16.34.5", false},
			{"172.32.0.1", true},
			{"192.168.0.1", false},
			{"169.254.40.50", false},
			{"127.0.0.1", false},
			{"224.0.0.251", false}, // IPv4 mDNS.
			{"255.255.255.255", false},
			{"198.51.100.7", false},
			{"2001:db8::77", ipv6},
			{"2001:db8:1::7", false},
			{"fd00::53", false},
			{"fe80::53", false},
			{"ff02::fb", false}, // IPv6 mDNS.
		} {
			found := false
			addr := netip.MustParseAddr(check.address)
			for _, prefix := range prefixes {
				if prefix.Contains(addr) {
					found = true
					break
				}
			}
			if found != check.captured {
				t.Errorf("IPv6 enabled = %t: capture %s = %t, want %t", ipv6, addr, found, check.captured)
			}
		}
	}
}
