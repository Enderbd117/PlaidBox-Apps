// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/gorilla/websocket"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestCommonAddressCases(t *testing.T) {
	var cases struct {
		Valid   map[string]string
		Invalid []string
	}
	b, e := os.ReadFile("../../tests/addresses.json")
	if e != nil || json.Unmarshal(b, &cases) != nil || len(cases.Valid) < 20 || len(cases.Invalid) < 40 {
		t.Fatal("address cases", e)
	}
	for raw, want := range cases.Valid {
		a, e := parseAddress(raw)
		if e != nil || a.String() != want {
			t.Errorf("parse %q got %q err=%v", raw, a.String(), e)
		}
		if round, e := parseAddress(want); e != nil || round != a {
			t.Errorf("not canonical %q", want)
		}
	}
	for _, raw := range cases.Invalid {
		if _, e := parseAddress(raw); e == nil {
			t.Errorf("invalid %q", raw)
		}
	}
}
func TestOverlayHints(t *testing.T) {
	for host, want := range map[string]bool{
		"100.63.255.255": false, "100.64.0.0": true, "100.127.255.255": true, "100.128.0.0": false, "10.1.2.3": false,
		"fd7a:115c:a1e0::1": true, "fd7a:115c:a1e1::1": false, "::ffff:100.64.0.2": true, "pc.ts.net": false,
	} {
		if overlayRange(host) != want {
			t.Errorf("overlay %q", host)
		}
	}
}
func TestRecordMigrationAndPrivacy(t *testing.T) {
	root := storage(t.TempDir())
	if filepath.Base(root.path(address{"192.168.1.2", basePort})) != "pc-192.168.1.2-47989.json" {
		t.Fatal("2.1.x path")
	}
	for i, h := range []string{"192.168.1.2", "100.64.0.3", "lab-pc.ts.net", "lab-pc.ts.net:51111", "[fd7a:115c:a1e0::3]:51111"} {
		a, e := parseAddress(h)
		if e != nil {
			t.Fatal(e)
		}
		id := &identity{Address: a.String(), Name: strconv.Itoa(i), ID: "0000000000000001", Port: a.port - 5, Server: []byte("mock")}
		if e = root.save(id); e != nil {
			t.Fatal(e)
		}
		check, e := root.load(a)
		if e != nil || check == nil || check.Name != id.Name {
			t.Fatal("saved record missing")
		}
		if i >= 2 && strings.Contains(filepath.Base(root.path(a)), a.ip) {
			t.Fatal("address in v2 filename")
		}
	}
	files, _ := os.ReadDir(string(root))
	b, e := os.ReadFile(filepath.Join(string(root), files[0].Name()))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(string(root), "pc-v2-copy.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if got, e := root.list(); e != nil || len(got) != 5 {
		t.Fatal("record set", got, e)
	}
}
func TestDiagnosisErrorsAreRedacted(t *testing.T) {
	for original, want := range map[error]error{
		&net.DNSError{Err: "secret"}: errDNS, syscall.ENETUNREACH: errRoute, syscall.ECONNREFUSED: errRefused,
		syscall.EPERM: errDenied, context.DeadlineExceeded: errTimeout, errPin: errPin,
	} {
		e := connectionError(&url.Error{Op: "GET", URL: "sensitive", Err: original}, false)
		if !errors.Is(e, want) || strings.Contains(e.Error(), "sensitive") {
			t.Fatal("failure class", e)
		}
	}
	if !strings.Contains(stageFailure(0, "4/-1").Error(), "RTSP") || !strings.Contains(stageFailure(9, "-1").Error(), "UDP") {
		t.Fatal("handshake stage")
	}
}
func testSession(t *testing.T) *session {
	t.Helper()
	return &session{srv: &server{data: storage(t.TempDir()), visible: func(context.Context) observation { return expected }}}
}
func TestDiagnosticsBeforePIN(t *testing.T) {
	var requests atomic.Int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/serverinfo" || r.Method != "GET" {
			t.Error("unexpected request")
		}
		io.WriteString(w, `<root status_code="200"><hostname>Test Desktop</hostname><appversion>7.1.431.-1</appversion><HttpsPort>47984</HttpsPort></root>`)
	}))
	defer fixture.Close()
	s := testSession(t)
	port := fixture.Listener.Addr().(*net.TCPAddr).Port
	q := command{Op: "diagnose", Address: fmt.Sprintf("localhost:%d", port)}
	out, e := s.run(t.Context(), q)
	if e != nil || out["type"] != "diagnostic" || out["ok"] != true || out["peer"] != "127.0.0.1" || out["paired"] != false || out["port"] != port || requests.Load() != 1 {
		t.Fatal("diagnostic", out, e)
	}
	q.Op = "open"
	out, e = s.run(t.Context(), q)
	if e != nil || out["type"] != "unpaired" || requests.Load() != 2 {
		t.Fatal("pre-pair", out, e)
	}
	if records, e := s.srv.data.list(); e != nil || len(records) != 0 {
		t.Fatal("unexpected identity")
	}
	fixture.Close()
	q.Op = "diagnose"
	q.Address = fmt.Sprintf("127.0.0.1:%d", port)
	out, e = s.run(t.Context(), q)
	if e != nil || out["ok"] != false || out["stage"] != "tcp" || out["tcp"] != false {
		t.Fatal("no listener", out, e)
	}
}
func TestPinnedPeerForLaunch(t *testing.T) {
	// All HTTPS calls terminate on the fixture, whose advertised address is
	// deliberately a different private address (as with a subnet gateway).
	svc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/serverinfo":
			io.WriteString(w, `<root status_code="200"><hostname>local</hostname><appversion>7.1.431.-1</appversion><PairStatus>1</PairStatus><ServerCodecModeSupport>1</ServerCodecModeSupport></root>`)
		case "/applist":
			io.WriteString(w, `<root status_code="200"><App><ID>2</ID><AppTitle>Test</AppTitle></App></root>`)
		case "/launch":
			io.WriteString(w, `<root status_code="200"><gamesession>1</gamesession><sessionUrl0>rtspenc://192.0.2.24:48010</sessionUrl0></root>`)
		default:
			t.Errorf("unexpected operation %s", r.URL.Path)
		}
	}))
	defer svc.Close()
	a := address{"localhost", basePort}
	cert := svc.TLS.Certificates[0]
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	id := &identity{ID: "0000000000000001", Address: a.String(), Port: svc.Listener.Addr().(*net.TCPAddr).Port, Server: leaf, Certificate: leaf, Key: testKey(t, cert.PrivateKey)}
	s := testSession(t)
	if e := s.srv.data.save(id); e != nil {
		t.Fatal(e)
	}
	out, e := s.run(t.Context(), command{Op: "diagnose", Address: a.String()})
	if e != nil || out["ok"] != true || out["protocol"] != "HTTPS" || out["paired"] != true || out["port"] != id.Port {
		t.Fatal("pinned diagnostic", out, e)
	}
	ctx := traceAction(t.Context())
	r, e := a.probe(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	b, e := a.launch(ctx, id, r, command{App: 2, Width: 1280, Height: 720, FPS: 30, Kbps: 6000})
	if e != nil || len(b) < 45 || !bytes.HasPrefix(b[44:], []byte("127.0.0.1\x00")) || !bytes.HasSuffix(b, []byte("rtspenc://127.0.0.1:48010\x00\x00")) {
		t.Fatal("selected stream target", e)
	}
	for _, v := range []string{"rtsp://other.name:48010", "rtsp://192.0.2.1:4000", "rtsp://127.0.0.1:48010/foo", "rtspenc://127.0.0.1:48010#", "rtsp://x@localhost:48010"} {
		if _, _, ok := a.sessionURL(ctx, v); ok {
			t.Error("bad RTSP URL", v)
		}
	}
}
func TestIPv6SessionURL(t *testing.T) {
	ctx := traceAction(t.Context())
	getTrace(ctx).peer = "fd7a:115c:a1e0::d"
	a := address{"desktop.ts.net", 47989}
	p, target, ok := a.sessionURL(ctx, "rtspenc://[fd7a:115c:a1e0:0:0:0:0:d]:48010")
	if !ok || !remotePath(ctx, p) || target != "rtspenc://[fd7a:115c:a1e0::d]:48010" {
		t.Fatal("IPv6 target")
	}
}
func TestSplitServiceSession(t *testing.T) {
	dir, e := os.MkdirTemp("", "ml-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	var ln net.Listener
	if runtime.GOOS == "windows" {
		ln, e = net.Listen("unix", path)
	} else {
		ln, e = privateListener(path)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	srv := testSession(t).srv
	srv.stopping = ctx
	engine := &http.Server{Handler: http.HandlerFunc(srv.engineHandler)}
	go engine.Serve(ln)
	defer engine.Close()
	ui := httptest.NewServer(srv.uiHandler(path))
	defer ui.Close()
	wsURL := "ws" + strings.TrimPrefix(ui.URL, "http") + "/session"
	hdr := http.Header{"Host": {endpoint}, "Origin": {"http://" + endpoint}}
	for _, tc := range []struct{ suffix, origin string }{{"?extra=bad", "http://" + endpoint}, {"", "http://localhost:4444"}, {"/other", "http://" + endpoint}} {
		bad := hdr.Clone()
		bad.Set("Origin", tc.origin)
		if c, _, e := websocket.DefaultDialer.Dial(wsURL+tc.suffix, bad); e == nil {
			c.Close()
			t.Fatal("accepted invalid frontend request")
		}
	}
	c, res, e := websocket.DefaultDialer.Dial(wsURL, hdr)
	if e != nil {
		t.Fatal("session handshake", res, e)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	var out event
	if c.ReadJSON(&out) != nil || out["type"] != "ready" || out["version"] != version {
		t.Fatal("ready event")
	}
	if c.WriteJSON(command{Op: "hosts"}) != nil || c.ReadJSON(&out) != nil || out["type"] != "hosts" {
		t.Fatal("hosts event")
	}
	if c.WriteJSON(command{Op: "stop"}) != nil {
		t.Fatal("closing")
	}
	if _, _, e = c.ReadMessage(); e == nil {
		t.Fatal("session did not close")
	}
}
