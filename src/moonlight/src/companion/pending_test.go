// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPendingIsNotConnected(t *testing.T) {
	ctx := traceAction(t.Context())
	trace := getTrace(ctx)
	seq := trace.beginAttempt("192.168.82.42")
	trace.recordSource(seq, "192.168.82.11")
	out := networkReport(ctx, address{"desktop", basePort}, nil, reply{}, 5*time.Second, context.DeadlineExceeded)
	src, ok := out["local"].(string)
	if out["reason"] != "timeout" || out["stage"] != "tcp" || out["tcp"] != false || !ok || !strings.HasPrefix(src, "192.168.82.11") || out["peer"] != "192.168.82.42" {
		t.Fatal(out)
	}
	if peerFor(ctx, "desktop") != "desktop" {
		t.Fatal("attempt must not select a peer")
	}
	trace.peer = "192.168.82.42"
	out = networkReport(ctx, address{"desktop", basePort}, nil, reply{}, 6*time.Second, context.DeadlineExceeded)
	if out["stage"] != "serverinfo" || out["tcp"] != true || !strings.Contains(out["message"].(string), "TCP 已连接") {
		t.Fatal(out)
	}
}
func TestFreshestSourceWins(t *testing.T) {
	tr := new(peerTrace)
	v6 := tr.beginAttempt("2001:db8::1")
	tr.recordSource(v6, "2001:db8::3")
	v4 := tr.beginAttempt("192.168.12.7")
	tr.recordSource(v6, "2001:db8::8")
	if _, loc, _ := tr.snapshot(); loc != "" {
		t.Fatal("stale source", loc)
	}
	tr.recordSource(v4, "192.168.12.1")
	tr.peer = "192.168.12.7"
	tr.recordSource(v4, "192.168.12.4")
	if peer, loc, _ := tr.snapshot(); peer != "192.168.12.7" || loc != "192.168.12.1" {
		t.Fatal(peer, loc)
	}
}
func TestSourceScopeAndPrivacy(t *testing.T) {
	netinfo := sourceInfo{name: "wlan0", prefix: netip.MustParsePrefix("192.168.1.11/23")}
	for peer, want := range map[string]string{"192.168.0.22": "same", "192.168.2.11": "different", "192.168.1.11": "self", "100.64.0.1": "", "203.0.113.2": ""} {
		ip, match := netinfo.lanInfo("192.168.1.11", peer)
		if ip != "192.168.1.11/23" || match != want {
			t.Fatal(ip, peer, match)
		}
	}
	for _, local := range []string{"", "203.0.113.63", "2001:db8::3", "fe80::1234"} {
		if ip, match := netinfo.lanInfo(local, "192.168.1.123"); ip != "" || match != "" {
			t.Fatalf("disclosed %q", local)
		}
	}
	netinfo.include("eth0", netinfo.prefix, netinfo.prefix.Addr())
	if !netinfo.multiple {
		t.Fatal("interface with duplicated IP must not be guessed")
	}
}
