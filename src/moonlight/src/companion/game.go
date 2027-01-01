// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const basePort = 47989

type address struct {
	ip   string
	port int
}

func (a address) String() string {
	if a.port == basePort {
		return a.ip
	}
	return net.JoinHostPort(a.ip, strconv.Itoa(a.port))
}

type identity struct {
	Address                  string
	Name                     string
	ID                       string
	Port                     int
	Certificate, Key, Server []byte
}
type device struct {
	Address string `json:"address"`
	Name    string `json:"name"`
}
type storage string

func (s storage) path(a address) string {
	// Preserve all 2.1.x IPv4 records in place. Names can contain dashes,
	// exceed NAME_MAX or have multiple textual representations.
	if ip, err := netip.ParseAddr(a.ip); err == nil && ip.Is4() {
		return filepath.Join(string(s), fmt.Sprintf("pc-%s-%d.json", a.ip, a.port))
	}
	return filepath.Join(string(s), fmt.Sprintf("pc-v2-%x.json", sha256.Sum256([]byte(a.String()))))
}
func (s storage) load(a address) (*identity, error) {
	return s.read(s.path(a), a.String())
}
func (s storage) read(path, expected string) (*identity, error) {
	st, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Size() > 128<<10 {
		return nil, errStorage
	}
	f, e := os.Open(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, errStorage
	}
	defer f.Close()
	var id identity
	if json.NewDecoder(io.LimitReader(f, 128<<10)).Decode(&id) != nil || (expected != "" && id.Address != expected) || id.Port < 1024 || id.Port > 65535 || len(id.ID) != 16 || len(id.Server) == 0 {
		return nil, errStorage
	}
	a, err := parseAddress(id.Address)
	if err != nil || a.String() != id.Address || path != s.path(a) {
		return nil, errStorage
	}
	return &id, nil
}

var errStorage = errors.New("无法读取或保存本机的配对记录，请检查应用数据目录")

func (s storage) save(id *identity) error {
	a, e := parseAddress(id.Address)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(string(s), ".paired-")
	if e != nil {
		return errStorage
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(id)
	if e != nil || f.Sync() != nil || f.Close() != nil {
		f.Close()
		return errStorage
	}
	if os.Rename(f.Name(), s.path(a)) != nil {
		return errStorage
	}
	return nil
}
func (s storage) list() ([]device, error) {
	out := []device{}
	files, e := os.ReadDir(string(s))
	if e != nil {
		return nil, errStorage
	}
	for _, f := range files {
		if !f.Type().IsRegular() || !strings.HasPrefix(f.Name(), "pc-") || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		id, e := s.read(filepath.Join(string(s), f.Name()), "")
		if e == nil && id != nil {
			out = append(out, device{id.Address, id.Name})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type application struct {
	ID    int    `xml:"ID" json:"id"`
	Title string `xml:"AppTitle" json:"title"`
}
type reply struct {
	XMLName    xml.Name      `xml:"root"`
	Status     int           `xml:"status_code,attr"`
	Name       string        `xml:"hostname"`
	Port       int           `xml:"HttpsPort"`
	Pair       int           `xml:"PairStatus"`
	AppVersion string        `xml:"appversion"`
	GFE        string        `xml:"GfeVersion"`
	Codec      uint32        `xml:"ServerCodecModeSupport"`
	Current    int           `xml:"currentgame"`
	State      string        `xml:"state"`
	Apps       []application `xml:"App"`
	Started    int           `xml:"gamesession"`
	Cancel     int           `xml:"cancel"`
	Resumed    int           `xml:"resume"`
	URL        string        `xml:"sessionUrl0"`
}

func decodeReply(b []byte) (reply, error) {
	var r reply
	if xml.Unmarshal(b, &r) != nil {
		return reply{}, errors.New("这台设备未返回有效的 Sunshine 响应，请检查地址和端口")
	}
	if r.Status != 200 {
		if r.Status == 401 || r.Status == 403 {
			return reply{}, errRevoked
		}
		return reply{}, fmt.Errorf("主机拒绝了请求（%d），请检查 Sunshine 的会话和权限", r.Status)
	}
	return r, nil
}
func hexID(n int) string { p := make([]byte, n); rand.Read(p); return hex.EncodeToString(p) }
func baseArgs(id string) url.Values {
	return url.Values{"uniqueid": {id}, "uuid": {hexID(16)}}
}

var errConnect = errors.New("无法与 Sunshine 通信。请核对电脑地址、端口和网络权限")
var errPin = errors.New("主机证书不匹配或已过期。请先核对主机身份，再决定是否移除配对")
var errRevoked = errors.New("主机未认可此配对，请在主机上确认后移除本机记录并重新配对")

func pinned(id *identity, leaf []byte) (*tls.Config, error) {
	if id == nil {
		return nil, errPin
	}
	cert, err := tls.X509KeyPair(id.Certificate, id.Key)
	if err != nil {
		return nil, errStorage
	}
	block, _ := pem.Decode(leaf)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errPin
	}
	want, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errPin
	}
	// Sunshine generates a self-signed certificate that has no host IP SAN.
	// Moonlight authenticates this exact leaf during PIN pairing. No CA fallback.
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		InsecureSkipVerify: true, // replaced by mandatory exact-certificate verification below
		VerifyConnection: func(cs tls.ConnectionState) error {
			now := time.Now()
			if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(want) || now.Before(want.NotBefore) || now.After(want.NotAfter) {
				return errPin
			}
			return nil
		}}, nil
}
func (a address) request(ctx context.Context, id *identity, s step) ([]byte, error) {
	port, scheme := a.port, "http"
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: dialSunshine(ctx, a.ip), TLSHandshakeTimeout: 4 * time.Second}
	if s.secure {
		if id == nil || id.Port < 1024 || id.Port > 65535 {
			return nil, errPin
		}
		port, scheme = id.Port, "https"
		var e error
		tr.TLSClientConfig, e = pinned(id, s.leaf)
		if e != nil {
			return nil, e
		}
	}
	if s.timeout <= 0 || s.timeout > 2*time.Minute {
		s.timeout = 2 * time.Minute
	}
	client := http.Client{Transport: tr, Timeout: s.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	endpoint := url.URL{Scheme: scheme, Host: net.JoinHostPort(a.ip, strconv.Itoa(port)), Path: s.path, RawQuery: s.query}
	method := "GET"
	if len(s.body) > 0 {
		method = "POST"
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(s.body))
	if e != nil {
		return nil, errWire
	}
	if s.contentType != "" {
		req.Header.Set("Content-Type", s.contentType)
	}
	res, e := client.Do(req)
	if errors.Is(e, errPin) {
		return nil, errPin
	}
	if e != nil {
		return nil, connectionError(e, s.secure)
	}
	defer res.Body.Close()
	if res.StatusCode == 403 || res.StatusCode == 401 {
		return nil, errRevoked
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("主机返回 HTTP %d，请检查 Sunshine", res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return nil, errWire
	}
	return b, nil
}

func (a address) api(ctx context.Context, id *identity, path string, args url.Values) (reply, error) {
	req := step{path: path, query: args.Encode(), timeout: 6 * time.Second}
	if id != nil {
		req.secure = true
		req.leaf = id.Server
	}
	if path == "/launch" || path == "/resume" {
		req.timeout = 25 * time.Second
	}
	b, e := a.request(ctx, id, req)
	if e != nil {
		return reply{}, e
	}
	return decodeReply(b)
}

func (a address) probe(ctx context.Context, id *identity) (reply, error) {
	unique := hexID(8)
	if id != nil {
		unique = id.ID
	}
	r, e := a.api(ctx, id, "/serverinfo", baseArgs(unique))
	if e != nil {
		return reply{}, e
	}
	if r.AppVersion == "" || len(r.AppVersion) > 64 || len(r.GFE) > 64 {
		return reply{}, errWire
	}
	if r.Port == 0 {
		r.Port = a.port - 5
	}
	if r.Port < 1024 || r.Port > 65535 {
		return reply{}, errWire
	}
	if r.Name == "" || len(r.Name) > 128 {
		r.Name = a.ip
	}
	if !strings.HasSuffix(r.State, "_SERVER_BUSY") {
		r.Current = 0
	}
	if id != nil && r.Pair != 1 {
		return reply{}, errRevoked
	}
	return r, nil
}

func (a address) library(ctx context.Context, id *identity) (reply, error) {
	r, e := a.api(ctx, id, "/applist", baseArgs(id.ID))
	if e != nil {
		return r, e
	}
	if len(r.Apps) > 2048 {
		return reply{}, errWire
	}
	if r.Apps == nil {
		r.Apps = []application{}
	}
	for _, v := range r.Apps {
		if v.ID <= 0 || v.ID > 0x7fffffff || strings.TrimSpace(v.Title) == "" || len(v.Title) > 512 {
			return reply{}, errWire
		}
	}
	return r, nil
}

func (a address) pair(ctx context.Context, core string, r reply, showPin func(string) error) (*identity, error) {
	val, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return nil, errCore
	}
	pin := fmt.Sprintf("%04d", val.Int64())
	id := &identity{Address: a.String(), Name: r.Name, ID: hexID(8), Port: r.Port}
	c, e := spawn(ctx, core, "--pair")
	if e != nil {
		return nil, e
	}
	defer c.finish()
	if sendPacket(c.input, 'P', []byte(pin+id.ID)) != nil {
		return nil, errCore
	}
	var last error
	shown := false
	for i := 0; i < 28; i++ {
		tag, b, e := readPacket(c.output)
		if e != nil {
			return nil, e
		}
		switch tag {
		case 'C':
			id.Certificate = b
		case 'K':
			id.Key = b
		case 'R':
			s, e := parseStep(b)
			if e != nil {
				return nil, e
			}
			if !shown && s.path == "/pair" {
				if e := showPin(pin); e != nil {
					return nil, e
				}
				shown = true
			}
			if s.secure {
				if len(s.leaf) == 0 {
					return nil, errPin
				}
				id.Server = append([]byte(nil), s.leaf...)
			}
			body, e := a.request(ctx, id, s)
			if e != nil && last == nil {
				last = e
			}
			if sendPacket(c.input, 'B', body) != nil {
				return nil, errCore
			}
		case 'D':
			if last != nil {
				return nil, last
			}
			switch string(b) {
			case "0":
				if !shown || len(id.Server) == 0 {
					return nil, errPin
				}
				return id, nil
			case "-2":
				return nil, errors.New("配对码不正确，请重新配对")
			case "-6":
				return nil, errors.New("主机正在处理另一台设备的配对，请稍后重试")
			case "-7":
				return nil, errors.New("Sunshine 拒绝了配对，请在电脑上检查当前请求是否已过期或被取消，然后重新配对")
			case "-8":
				return nil, errPin
			default:
				return nil, fmt.Errorf("配对未完成（%s），请检查 Sunshine 的配对请求", b)
			}
		default:
			return nil, errWire
		}
	}
	return nil, errWire
}

var versionFormat = regexp.MustCompile("^[0-9]{1,6}([.][0-9]{1,6}){2}[.]-?[0-9]{1,6}$")

// Limit both the negotiated mode and decoder allocations. Only 8-bit SDR.
func streamParameters(q command, mask uint32) (uint32, error) {
	size := [2]int{q.Width, q.Height}
	switch size {
	case [2]int{960, 540}, [2]int{1280, 720}, [2]int{1600, 900}, [2]int{1920, 1080}, [2]int{1280, 800}, [2]int{1920, 1200}:
	default:
		return 0, errors.New("分辨率不受支持")
	}
	if (q.FPS != 30 && q.FPS != 60) || q.Kbps < 1000 || q.Kbps > 60000 || q.App < 1 || q.App > 0x7fffffff || q.Gamepads < 0 || q.Gamepads > 15 {
		return 0, errors.New("串流参数不在支持范围内")
	}
	if q.Planar && !q.Compat {
		return 0, errors.New("原始画面传输仅用于兼容解码")
	}
	if q.Compat && q.Codec != "" && q.Codec != "h264" && q.Codec != "hevc" {
		return 0, errors.New("兼容解码仅支持 H.264 和 HEVC")
	}
	if q.Compat && !q.Planar && (q.FPS != 30 || q.Height > 1080) {
		return 0, errors.New("JPEG 兼容显示最高支持 1080p 30 FPS")
	}
	switch q.Codec {
	case "", "h264":
		return 1, nil
	case "hevc":
		if mask&0x100 != 0 {
			return 0x100, nil
		}
	case "av1":
		if mask&0x10000 != 0 {
			return 0x1000, nil
		}
	}
	return 0, errors.New("主机不支持所选视频编码，请在设置中切换为自动")
}

func launchPadMask(q command) int {
	if q.SinglePad && q.Gamepads != 0 {
		return 1
	}
	return q.Gamepads
}

func (a address) launch(ctx context.Context, id *identity, r reply, q command) ([]byte, error) {
	w, h, fps, rate := q.Width, q.Height, q.FPS, q.Kbps
	format, err := streamParameters(q, r.Codec)
	if err != nil {
		return nil, err
	}
	if !versionFormat.MatchString(r.AppVersion) {
		return nil, errors.New("不支持这台主机的协议版本")
	}
	if r.Current != 0 && r.Current != q.App {
		return nil, errors.New("主机上已有其他会话，请在电脑上结束它再切换应用")
	}
	if r.Current != 0 && !q.Resume {
		return nil, errors.New("主机已有会话，请刷新列表并选择继续")
	}
	if r.Current == 0 && q.Resume {
		return nil, errors.New("主机会话已结束，请刷新列表后重新启动")
	}
	if id == nil || r.Pair != 1 {
		return nil, errRevoked
	}
	apps, e := a.library(ctx, id)
	if e != nil {
		return nil, e
	}
	allowed := false
	for _, v := range apps.Apps {
		if q.App == v.ID {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, errors.New("未找到该应用，请刷新主机列表")
	}
	path := "/launch"
	if r.Current != 0 {
		path = "/resume"
	}
	args := baseArgs(id.ID)
	audioMode := "0"
	if q.KeepAudio {
		audioMode = "1"
	}
	pads := strconv.Itoa(launchPadMask(q))
	key := make([]byte, 20)
	rand.Read(key)
	for k, v := range map[string]string{
		"appid": strconv.Itoa(q.App), "mode": fmt.Sprintf("%dx%dx%d", w, h, fps), "additionalStates": "1", "sops": "0",
		"rikey": hex.EncodeToString(key[:16]), "rikeyid": strconv.FormatUint(uint64(be.Uint32(key[16:])), 10),
		"localAudioPlayMode": audioMode, "surroundAudioInfo": "196610", "remoteControllersBitmap": pads, "gcmap": pads, "corever": "1"} {
		args.Set(k, v)
	}
	session, e := a.api(ctx, id, path, args)
	if e != nil {
		return nil, e
	}
	peer, target, valid := a.sessionURL(ctx, session.URL)
	if (session.Started == 0 && session.Resumed == 0) || !valid {
		return nil, errors.New("主机没有返回有效的本机会话，请检查 Sunshine 编码器")
	}
	b := make([]byte, 44)
	be.PutUint32(b[40:44], format)
	for i, x := range []uint32{uint32(w), uint32(h), uint32(fps), uint32(rate), r.Codec} {
		be.PutUint32(b[4*i:], x)
	}
	copy(b[20:40], key)
	for _, v := range []string{peer, r.AppVersion, r.GFE, target} {
		b = append(b, v...)
		b = append(b, 0)
	}
	if remotePath(ctx, peer) {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return b, nil
}
