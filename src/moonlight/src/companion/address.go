// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	minBase = 1029  // HTTPS is normally base - 5
	maxBase = 65514 // RTSP is normally base + 21
)

var errAddress = errors.New("请输入电脑的 IP 或主机名，可附加 Sunshine 基准端口。IPv6 加端口时用 [地址]:端口")
var hostLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var numericAlias = regexp.MustCompile("^(0x[0-9a-f]+|[0-9]+)([.](0x[0-9a-f]+|[0-9]+))*$")

func unicast(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
func canonicalHost(host string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), unicast(ip)
	}
	if len(host) > 254 || strings.IndexFunc(host, func(c rune) bool { return c > 127 }) != -1 {
		return "", false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(host) > 253 || numericAlias.MatchString(host) {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if !hostLabel.MatchString(label) {
			return "", false
		}
	}
	return host, true
}
func parseAddress(raw string) (address, error) {
	text := strings.TrimSpace(raw)
	if text == "" || len(text) > 260 {
		return address{}, errAddress
	}
	host, port := text, basePort
	var suffix string
	if strings.HasPrefix(text, "[") {
		close := strings.IndexByte(text, ']')
		if close < 2 {
			return address{}, errAddress
		}
		host, suffix = text[1:close], text[close+1:]
		if !strings.Contains(host, ":") {
			return address{}, errAddress
		}
	} else if strings.Count(text, ":") == 1 {
		i := strings.IndexByte(text, ':')
		host, suffix = text[:i], text[i:]
	}
	if suffix != "" {
		p, e := strconv.Atoi(suffix[1:])
		if suffix[0] != ':' || e != nil || p < minBase || p > maxBase || strconv.Itoa(p) != suffix[1:] {
			return address{}, errAddress
		}
		port = p
	}
	name, ok := canonicalHost(host)
	if !ok {
		return address{}, errAddress
	}
	return address{name, port}, nil
}

// Keep a user-entered name for storage, but use the peer actually reached by
// this HTTPS exchange for every stream socket. A multi-address name must not
// be resolved a second time by the C worker.
func (a address) sessionURL(ctx context.Context, raw string) (string, string, bool) {
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 330 || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || u.RawPath != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "rtsp" && u.Scheme != "rtspenc") {
		return "", "", false
	}
	n, e := strconv.Atoi(u.Port())
	host, ok := canonicalHost(u.Hostname())
	peer := peerFor(ctx, a.ip)
	if !ok || e != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != u.Port() {
		return "", "", false
	}
	if host != a.ip && host != peer {
		// Sunshine advertises its own local endpoint. Behind NAT or a subnet
		// router that may be a different numeric address. Never dial that IP.
		// Accept only the expected port from a completed, pinned launch call.
		resolved, _, _ := getTrace(ctx).snapshot()
		if _, err := netip.ParseAddr(host); err != nil || resolved == "" || n != a.port+21 {
			return "", "", false
		}
	}
	u.Host = net.JoinHostPort(peer, u.Port())
	return peer, u.String(), true
}
