// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/dns/dnsmessage"
)

// A single, user-initiated DNS-SD lookup. Only Wi-Fi interfaces and Sunshine's
// advertised service are eligible. Never walk an IP range or query a gateway.
const serviceName = "_nvstream._tcp.local."

type wireless struct {
	ip     netip.Addr
	subnet netip.Prefix
}

func wifiInterfaces() []wireless {
	devices, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []wireless
	for _, nic := range devices {
		if (nic.Flags & (net.FlagUp | net.FlagMulticast | net.FlagLoopback)) != (net.FlagUp | net.FlagMulticast) {
			continue
		}
		name := strings.ToLower(nic.Name)
		if !strings.HasPrefix(name, "wlan") && !strings.HasPrefix(name, "wifi") && !strings.HasPrefix(name, "wlp") {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, raw := range addrs {
			network, err := netip.ParsePrefix(raw.String())
			if err != nil || network.Bits() < 8 || network.Bits() > 30 {
				continue
			}
			ip := network.Addr()
			if !ip.Is4() || !ip.IsPrivate() {
				continue
			}
			out = append(out, wireless{ip, network.Masked()})
			if len(out) >= 4 {
				return out
			}
		}
	}
	return out
}
func discoveryQuestion() []byte {
	message := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName(serviceName), Type: dnsmessage.TypePTR, Class: 0x8001,
	}}}
	b, _ := message.Pack()
	return b
}

func hostFromAnnouncement(packet []byte, source netip.AddrPort, w wireless) (device, bool) {
	ip := source.Addr().Unmap()
	if source.Port() != 5353 || !ip.Is4() || !ip.IsPrivate() || !w.subnet.Contains(ip) || ip == w.ip || len(packet) > 4096 {
		return device{}, false
	}
	var m dnsmessage.Message
	if err := m.Unpack(packet); err != nil || !m.Response || m.Truncated || m.RCode != dnsmessage.RCodeSuccess {
		return device{}, false
	}
	names := map[string]bool{}
	for _, r := range m.Answers {
		if p, ok := r.Body.(*dnsmessage.PTRResource); ok && r.Header.TTL > 0 && strings.EqualFold(r.Header.Name.String(), serviceName) {
			names[strings.ToLower(p.PTR.String())] = true
		}
	}
	for _, r := range append(m.Answers, m.Additionals...) {
		srv, ok := r.Body.(*dnsmessage.SRVResource)
		name := r.Header.Name.String()
		key := strings.ToLower(name)
		if !ok || r.Header.TTL == 0 || !names[key] || !strings.HasSuffix(key, "."+serviceName) || srv.Port < minBase || srv.Port > maxBase {
			continue
		}
		title := strings.TrimSpace(name[:len(name)-len(serviceName)-1])
		if len(title) == 0 || len(title) > 100 || strings.IndexFunc(title, unicode.IsControl) >= 0 {
			continue
		}
		// Use only this datagram's own sender. Ignore any addresses in additional records.
		return device{address{ip.String(), int(srv.Port)}.String(), title}, true
	}
	return device{}, false
}

func discover(ctx context.Context) ([]device, bool) {
	interfaces := wifiInterfaces()
	out := []device{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	seen := map[string]bool{}
	for _, w := range interfaces {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(w.ip.AsSlice())})
			if e != nil {
				return
			}
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			if ctx.Err() != nil {
				return
			}
			dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
			_ = c.SetDeadline(time.Now().Add(1600 * time.Millisecond))
			if _, e := c.WriteToUDP(discoveryQuestion(), dst); e != nil {
				return
			}
			var b [4097]byte
			for range 64 {
				n, addr, err := c.ReadFromUDPAddrPort(b[:])
				if err != nil || ctx.Err() != nil {
					return
				}
				if d, ok := hostFromAnnouncement(b[:n], addr, w); ok {
					mu.Lock()
					if len(out) < 12 && !seen[d.Address] {
						seen[d.Address] = true
						out = append(out, d)
					}
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, len(interfaces) > 0
}
