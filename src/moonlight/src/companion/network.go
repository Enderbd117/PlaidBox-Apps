// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// One trace per user action. Never collect URLs, authentication data or
// payloads. Parallel cover downloads share this action's selected peer.
type traceKey struct{}
type peerTrace struct {
	mu         sync.Mutex
	attempt    string
	serial     uint64
	diagnostic bool
	peer       string
	local      string
}

func traceAction(ctx context.Context) context.Context {
	return context.WithValue(ctx, traceKey{}, new(peerTrace))
}
func getTrace(ctx context.Context) *peerTrace {
	t, _ := ctx.Value(traceKey{}).(*peerTrace)
	return t
}
func (t *peerTrace) beginAttempt(peer string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.serial++
	t.attempt = peer
	if t.peer == "" {
		t.local = ""
	}
	return t.serial
}
func (t *peerTrace) recordSource(attempt uint64, local string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// A late observation from the other address family cannot replace the
	// selected peer or the most recent attempt.
	if t.serial == attempt && t.peer == "" {
		t.local = local
	}
}
func (t *peerTrace) snapshot() (peer, local, attempt string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.peer, t.local, t.attempt
}
func peerFor(ctx context.Context, fallback string) string {
	if peer, _, _ := getTrace(ctx).snapshot(); peer != "" {
		return peer
	}
	return fallback
}
func dialSunshine(parent context.Context, host string) func(context.Context, string, string) (net.Conn, error) {
	t := getTrace(parent)
	return func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		raw, port, err := net.SplitHostPort(endpoint)
		if err != nil || raw != host || network != "tcp" {
			return nil, errAddress
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		// Go handles dual-stack DNS and Happy Eyeballs. This callback only validates
		// and records the result. It never changes system routes or socket options.
		d.ControlContext = func(dialCtx context.Context, _, target string, raw syscall.RawConn) error {
			dest, e := netip.ParseAddrPort(target)
			if e != nil || !unicast(dest.Addr()) {
				return errAddress
			}
			if t != nil {
				attempt := t.beginAttempt(dest.Addr().Unmap().String())
				t.watchSource(dialCtx, raw, attempt)
			}
			return nil
		}
		c, e := d.DialContext(ctx, network, net.JoinHostPort(peerFor(parent, host), port))
		if e != nil {
			return nil, e
		}
		if t != nil {
			remote := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String()
			local := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String()
			t.mu.Lock()
			if t.peer != "" && t.peer != remote {
				t.mu.Unlock()
				c.Close()
				return nil, errConnect
			}
			t.peer, t.local = remote, local
			t.mu.Unlock()
		}
		return c, nil
	}
}

var tail4 = netip.MustParsePrefix("100.64.0.0/10")
var tail6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

func overlayRange(host string) bool {
	ip, e := netip.ParseAddr(host)
	return e == nil && (tail4.Contains(ip.Unmap()) || tail6.Contains(ip.Unmap()))
}

// The kernel-selected source is evidence about this single socket. The
// owning interface is not proof of the physical egress path or reachability.
type sourceInfo struct {
	name     string
	tun      bool
	known    bool
	prefix   netip.Prefix
	multiple bool
}

func (r *sourceInfo) include(name string, prefix netip.Prefix, local netip.Addr) {
	if !prefix.IsValid() || prefix.Addr().Unmap() != local {
		return
	}
	if r.name != "" && r.name != name {
		r.multiple = true
		return
	}
	r.name = name
	r.prefix = prefix
}
func pathInfo(local string) (r sourceInfo) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	r.known = true
	ip, _ := netip.ParseAddr(local)
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 {
			continue
		}
		if nic.Name == "tailscale0" {
			r.tun = true
		}
		if !ip.IsValid() {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e == nil {
				r.include(nic.Name, p, ip)
			}
		}
	}
	if r.multiple {
		r.name = ""
		r.prefix = netip.Prefix{}
	}
	return
}
func (r sourceInfo) lanInfo(local, peer string) (source, relation string) {
	ip, err := netip.ParseAddr(local)
	if err != nil || !ip.Is4() || !(ip.IsPrivate() || overlayRange(local) || ip.IsLoopback()) {
		return
	}
	source = ip.String()
	dest, e := netip.ParseAddr(peer)
	if !r.prefix.IsValid() || !r.prefix.Addr().Is4() || r.prefix.Addr() != ip || r.prefix.Bits() <= 0 || r.prefix.Bits() >= 32 {
		return
	}
	source += "/" + strconv.Itoa(r.prefix.Bits())
	if e == nil && dest.Is4() && dest.IsPrivate() && ip.IsPrivate() && r.name != "tailscale0" {
		switch {
		case dest == ip:
			relation = "self"
		case r.prefix.Contains(dest):
			relation = "same"
		default:
			relation = "different"
		}
	}
	return
}
func remotePath(ctx context.Context, peer string) bool {
	if overlayRange(peer) {
		return true
	}
	_, local, _ := getTrace(ctx).snapshot()
	return pathInfo(local).name == "tailscale0"
}

var (
	errDNS     = errors.New("主机名解析失败。请先试电脑的数字 IP，使用 MagicDNS 时请确认车机能解析该名称")
	errRefused = errors.New("目标端口拒绝连接。请确认 Sunshine 正在运行，填写基准端口而非管理网页端口")
	errRoute   = errors.New("网络或主机不可达。请检查 Wi-Fi、地址是否冲突，或 Tailscale 是否提供系统路由")
	errDenied  = errors.New("系统拒绝了本次网络连接，请检查 PlaidBox 和当前网络的访问权限")
	errTimeout = errors.New("等待主机响应超时。请检查电脑在线状态、防火墙、Wi-Fi 客户端隔离或 Tailscale 访问规则")
	errTLS     = errors.New("未能完成与 Sunshine 的加密通信。请核对 HTTPS 端口和主机配对状态")
)

func connectionError(err error, secure bool) error {
	var de *net.DNSError
	switch {
	case errors.Is(err, errPin):
		return errPin
	case errors.Is(err, errAddress):
		return errAddress
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.As(err, &de):
		return errDNS
	case errors.Is(err, syscall.ECONNREFUSED):
		return errRefused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETDOWN):
		return errRoute
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM), errors.Is(err, os.ErrPermission):
		return errDenied
	case errors.Is(err, context.DeadlineExceeded), os.IsTimeout(err):
		return errTimeout
	case secure:
		return errTLS
	}
	return errConnect
}
func networkReport(ctx context.Context, a address, id *identity, reply reply, elapsed time.Duration, err error) event {
	peer, local, attempt := getTrace(ctx).snapshot()
	tcp := peer != ""
	if !tcp {
		peer = attempt
	}
	if peer == "" {
		if _, e := netip.ParseAddr(a.ip); e == nil {
			peer = a.ip
		}
	}
	nic := pathInfo(local)
	sourceIP, relation := nic.lanInfo(local, peer)
	overlay := overlayRange(peer) || strings.HasSuffix(a.ip, ".ts.net") || nic.name == "tailscale0"
	reason := ""
	protocol, port := "HTTP", a.port
	if id != nil {
		protocol, port = "HTTPS", id.Port
	}
	stage := "serverinfo"
	msg := "Sunshine 已响应，可以开始配对"
	if id != nil {
		msg = "Sunshine 已响应，配对证书验证通过"
	}
	if err != nil {
		msg = err.Error()
		timedOut := errors.Is(err, errTimeout) || errors.Is(err, context.DeadlineExceeded)
		switch {
		case timedOut && !tcp:
			reason = "timeout"
			msg = "TCP 握手超时，尚未向 Sunshine 发送主机信息请求。"
		case timedOut && tcp:
			msg = "TCP 已连接，但主机未在时限内返回完整响应。"
		case errors.Is(err, errRefused):
			reason = "refused"
		case errors.Is(err, errRoute):
			reason = "unreachable"
		case errors.Is(err, errDenied):
			reason = "denied"
		}
		switch {
		case errors.Is(err, errDNS):
			stage = "dns"
		case errors.Is(err, errStorage):
			stage = "storage"
		case errors.Is(err, errPin), errors.Is(err, errTLS):
			stage = "tls"
		case errors.Is(err, errRevoked):
			stage = "pair"
		case !tcp:
			stage = "tcp"
		}
	}
	return event{"type": "diagnostic", "address": a.String(), "base": a.port, "port": port,
		"protocol": protocol, "ok": err == nil, "tcp": tcp, "stage": stage, "message": msg,
		"name": reply.Name, "paired": id != nil && err == nil, "record": id != nil, "https": reply.Port,
		"peer": peer, "source": nic.name, "local": sourceIP, "relation": relation, "ambiguous": nic.multiple, "tun": nic.tun, "known": nic.known, "overlay": overlay, "reason": reason,
		"elapsed": elapsed.Milliseconds()}
}

func stageFailure(n int, code string) error {
	if ns, rest, ok := strings.Cut(code, "/"); ok {
		if v, e := strconv.Atoi(ns); e == nil {
			n, code = v, rest
		}
	}
	stage := map[int]string{1: "初始化", 2: "主机地址", 3: "音频初始化", 4: "RTSP 协商", 5: "控制通道初始化", 6: "视频初始化", 7: "输入初始化", 8: "控制通道连接", 9: "视频连接", 10: "音频连接", 11: "输入连接"}[n]
	if stage == "" {
		stage = "串流协商"
	}
	note := "请检查主机编码器和网络"
	if n == 4 {
		note = "请检查 Sunshine 的 RTSP 端口和编码器状态"
	}
	if n >= 8 {
		note = "请检查 Sunshine 所需的 UDP 通信、防火墙和网络访问规则"
	}
	if _, e := strconv.Atoi(code); e != nil {
		code = "?"
	}
	return errors.New(stage + "失败（" + code + "）。" + note)
}
