//go:build !linux

package netx

import "net/netip"

// PreferredLifetimes is only known on Linux (netlink).
func PreferredLifetimes() map[netip.Addr]uint32 { return nil }
