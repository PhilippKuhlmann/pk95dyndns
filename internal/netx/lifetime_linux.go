//go:build linux

package netx

import (
	"encoding/binary"
	"net/netip"
	"syscall"
)

// PreferredLifetimes returns the remaining preferred lifetime in seconds of every IPv6 address of
// this network namespace (0xffffffff: forever), from netlink; nil if it cannot be read.
// /proc/net/if_inet6 does not show it.
func PreferredLifetimes() map[netip.Addr]uint32 {
	b, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_INET6)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil
	}
	out := map[netip.Addr]uint32{}
	for i := range msgs {
		if msgs[i].Header.Type != syscall.RTM_NEWADDR {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msgs[i])
		if err != nil {
			continue
		}
		var addr netip.Addr
		var pref uint32
		var known bool
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFA_ADDRESS:
				if len(a.Value) == 16 {
					addr = netip.AddrFrom16([16]byte(a.Value))
				}
			case syscall.IFA_CACHEINFO: // struct ifa_cacheinfo: ifa_prefered, ifa_valid, cstamp, tstamp
				if len(a.Value) >= 4 {
					pref, known = binary.NativeEndian.Uint32(a.Value[:4]), true
				}
			}
		}
		if addr.IsValid() && known {
			out[addr] = pref
		}
	}
	return out
}
