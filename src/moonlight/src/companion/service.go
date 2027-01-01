// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

// The engine only accepts our app's session protocol on a private filesystem
// socket. Only the UI listens on loopback, in the browser's network context.
func sessionRequest(r *http.Request) bool {
	return r.Method == "GET" && sameOrigin(r) && r.URL.Path == "/session" && r.URL.RawPath == "" &&
		r.URL.RawQuery == "" && !r.URL.ForceQuery && r.ContentLength == 0 && len(r.TransferEncoding) == 0 &&
		r.URL.Host == "" && !r.URL.IsAbs() && websocket.IsWebSocketUpgrade(r) &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		len(r.Header.Values("Origin")) == 1 && r.Header.Get("Sec-WebSocket-Version") == "13"
}
func (srv *server) engineHandler(w http.ResponseWriter, r *http.Request) {
	if !sessionRequest(r) {
		http.Error(w, "Unavailable", http.StatusForbidden)
		return
	}
	srv.handle(w, r)
}
func (srv *server) uiHandler(socket string) http.Handler {
	tr := &http.Transport{Proxy: nil, DisableCompression: true,
		MaxResponseHeaderBytes: 8192, ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
		}}
	// This hop has one fixed destination. Rebuild the request from scratch
	// rather than forwarding browser cookies, forwarding headers or URLs.
	link := &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL = &url.URL{Scheme: "http", Host: endpoint, Path: "/session"}
			p.Out.Host = endpoint
			p.Out.Header = make(http.Header)
			p.Out.Header.Set("Upgrade", "websocket")
			p.Out.Header.Set("Connection", "Upgrade")
			p.Out.Header.Set("Origin", "http://"+endpoint)
			p.Out.Header.Set("Sec-WebSocket-Key", p.In.Header.Get("Sec-WebSocket-Key"))
			p.Out.Header.Set("Sec-WebSocket-Version", "13")
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/session" {
			srv.handle(w, r)
			return
		}
		if !sessionRequest(r) {
			http.Error(w, "Unavailable", http.StatusForbidden)
			return
		}
		link.ServeHTTP(w, r)
	})
}
func privateListener(socket string) (net.Listener, error) {
	dir := filepath.Dir(socket)
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, errors.New("invalid private runtime directory")
	}
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unexpected IPC file")
		}
		test, err := net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			test.Close()
			return nil, errors.New("engine already running")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if e = os.Remove(socket); e != nil {
			return nil, e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, e := net.Listen("unix", socket)
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(socket, 0600); e != nil {
		ln.Close()
		return nil, e
	}
	return ln, nil
}
func (srv *server) serve(role string) error {
	socket := filepath.Join(filepath.Dir(srv.core), "ipc", "session.sock")
	var ln net.Listener
	var e error
	h := &http.Server{ReadHeaderTimeout: 4 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 16384}
	switch role {
	case "ui":
		h.Handler = srv.uiHandler(socket)
		ln, e = net.Listen("tcp4", endpoint)
	case "engine":
		h.Handler = http.HandlerFunc(srv.engineHandler)
		ln, e = privateListener(socket)
	default:
		return errors.New("missing role")
	}
	if e != nil {
		return fmt.Errorf("listen: %w", e)
	}
	defer ln.Close()
	stop := context.AfterFunc(srv.stopping, func() { _ = h.Close() })
	defer stop()
	if e = h.Serve(ln); !errors.Is(e, http.ErrServerClosed) {
		return e
	}
	srv.admission.Lock()
	srv.sessions.Wait()
	srv.admission.Unlock()
	return nil
}
