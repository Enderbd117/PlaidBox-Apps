// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func describe(a address, info reply, elapsed time.Duration) event {
	return event{"address": a.String(), "name": info.Name, "current": info.Current, "protocol": info.AppVersion,
		"hevc": info.Codec&0x100 != 0, "av1": info.Codec&0x10000 != 0,
		"elapsed": elapsed.Milliseconds(), "sunshine": strings.HasPrefix(info.State, "SUNSHINE_")}
}

func canQuit(q command, info reply) bool {
	// The UI must explicitly repeat the running app's ID after the destructive
	// confirmation, and the host must still report that app immediately before cancel.
	return q.Op == "quit" && q.App > 0 && q.App == q.Confirm && q.App == info.Current && info.Pair == 1
}

type coverQueue struct {
	catalog     uint32
	allowed     map[int]bool
	outstanding map[int]bool
	requests    chan int
}

// Status checks and image downloads may never make the next tap wait.
// Only one task exists at a time. Switching pages kills its outstanding HTTP requests.
func (s *session) stopTasks() {
	s.background.Lock()
	defer s.background.Unlock()
	if s.task != nil {
		s.task()
		s.task = nil
	}
	s.covers = nil
}
func (s *session) list(parent context.Context) (event, error) {
	hosts, err := s.srv.data.list()
	if err != nil {
		return nil, err
	}
	s.generation++
	token := s.generation
	if len(hosts) > 0 {
		ctx, cancel := context.WithCancel(parent)
		s.background.Lock()
		s.task = cancel
		s.background.Unlock()
		go func() {
			// Let the initial list render before the first status event.
			select {
			case <-ctx.Done():
				return
			case <-time.After(180 * time.Millisecond):
			}
			if s.srv.viewBlock(ctx) != "" || s.revoked.Load() {
				return
			}
			sem := make(chan struct{}, 3)
			for i, pc := range hosts {
				if i >= 24 {
					return
				}
				select {
				case <-ctx.Done():
					return
				case sem <- struct{}{}:
				}
				go func() {
					defer func() { <-sem }()
					a, e := parseAddress(pc.Address)
					if e != nil {
						return
					}
					id, e := s.srv.data.load(a)
					if e != nil || id == nil {
						return
					}
					call, stop := context.WithTimeout(ctx, 2200*time.Millisecond)
					begin := time.Now()
					info, e := a.probe(call, id)
					elapsed := time.Since(begin)
					stop()
					if ctx.Err() != nil || s.revoked.Load() {
						return
					}
					result := event{"address": pc.Address, "online": false}
					if e == nil {
						result = describe(a, info, elapsed)
						result["online"] = true
					} else if e == errPin || e == errRevoked {
						result["review"] = true
					}
					result["type"] = "availability"
					result["catalog"] = token
					_ = s.emit(result)
				}()
			}
		}()
	}
	return event{"type": "hosts", "hosts": hosts, "catalog": token}, nil
}

func (s *session) beginCovers(parent context.Context, a address, id *identity, apps []application) uint32 {
	s.generation++
	queue := &coverQueue{catalog: s.generation, allowed: make(map[int]bool), outstanding: make(map[int]bool), requests: make(chan int, 96)}
	for _, v := range apps {
		if v.ID > 0 && v.ID <= 0x7fffffff {
			queue.allowed[v.ID] = true
		}
	}
	ctx, cancel := context.WithCancel(parent)
	s.background.Lock()
	s.task = cancel
	s.covers = queue
	s.background.Unlock()
	for range 2 {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case app := <-queue.requests:
					if ctx.Err() != nil || s.revoked.Load() {
						return
					}
					args := baseArgs(id.ID)
					args.Set("appid", strconv.Itoa(app))
					args.Set("AssetType", "2")
					args.Set("AssetIdx", "0")
					raw, e := a.request(ctx, id, step{secure: true, leaf: id.Server, path: "/appasset", query: args.Encode(), timeout: 4400 * time.Millisecond})
					if ctx.Err() != nil || s.revoked.Load() {
						return
					}
					s.background.Lock()
					delete(queue.outstanding, app)
					s.background.Unlock()
					if e != nil || !validCover(raw) {
						continue
					}
					// B | catalog | app id | bounded PNG or JPEG. Never forward a URL or SVG.
					frame := make([]byte, 9+len(raw))
					frame[0] = 'B'
					be.PutUint32(frame[1:5], queue.catalog)
					be.PutUint32(frame[5:9], uint32(app))
					copy(frame[9:], raw)
					if s.send(websocket.BinaryMessage, frame) != nil {
						return
					}
				}
			}
		}()
	}
	return queue.catalog
}

func validCover(b []byte) bool {
	if len(b) > 1<<20 {
		return false
	}
	info, kind, err := image.DecodeConfig(bytes.NewReader(b))
	return err == nil && (kind == "png" || kind == "jpeg") && info.Width >= 12 && info.Height >= 12 && info.Width <= 2048 && info.Height <= 2048 && info.Width*info.Height <= 2400000
}
func (s *session) queueImages(q command) {
	s.background.Lock()
	defer s.background.Unlock()
	queue := s.covers
	if queue == nil || q.Catalog != queue.catalog || len(q.Images) > 24 {
		return
	}
	for _, app := range q.Images {
		if !queue.allowed[app] || queue.outstanding[app] {
			continue
		}
		select {
		case queue.requests <- app:
			queue.outstanding[app] = true
		default:
			return
		}
	}
}
