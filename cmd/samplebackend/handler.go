package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDelayMS   = 60_000
	maxStreamMiB = 2048
	maxFailKeys  = 10_000
	maxKeyLen    = 128
)

// handler holds the counters. Each newHandler call has its own, so tests do not
// affect each other.
type handler struct {
	requests    atomic.Int64
	connections atomic.Int64

	// slowFile makes every answer slow while it holds a number of milliseconds. For
	// the networking lab; "" turns it off.
	slowFile string

	mu    sync.Mutex
	fails map[string]int // key -> 503 responses sent so far
}

// newHandler returns the backend. To have /stats count connections, the server
// must also use connState (see newServer).
func newHandler() *handler {
	return &handler{fails: make(map[string]int)}
}

// connState counts each accepted connection once.
func (h *handler) connState(_ net.Conn, state http.ConnState) {
	if state == http.StateNew {
		h.connections.Add(1)
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.requests.Add(1)
	if h.slowFile != "" {
		text, _ := os.ReadFile(h.slowFile) // no file: not slow
		if ms, _ := strconv.Atoi(strings.TrimSpace(string(text))); ms > 0 {
			select {
			case <-time.After(time.Duration(min(ms, maxDelayMS)) * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
	}

	switch r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:] {
	case "echo":
		echo(w, r)
	case "ok":
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "delay":
		delay(w, r)
	case "fail":
		h.fail(w, r)
	case "stream":
		stream(w, r)
	case "stats":
		writeJSON(w, http.StatusOK, map[string]int64{
			"requests":    h.requests.Load(),
			"connections": h.connections.Load(),
		})
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

type echoResponse struct {
	Method     string      `json:"method"`
	Host       string      `json:"host"`
	Path       string      `json:"path"`
	Query      url.Values  `json:"query"`
	Headers    http.Header `json:"headers"`
	BodyLength int64       `json:"body_length"`
	BodySHA256 string      `json:"body_sha256"`
}

func echo(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid query string")
		return
	}
	// io.Copy feeds the hash in small pieces, so the body is never held whole.
	hash := sha256.New()
	n, err := io.Copy(hash, r.Body)
	if err != nil {
		slog.Warn("echo: read body", "error", err)
		writeError(w, http.StatusBadRequest, "could not read body")
		return
	}
	writeJSON(w, http.StatusOK, echoResponse{
		Method:     r.Method,
		Host:       r.Host,
		Path:       r.URL.Path,
		Query:      query,
		Headers:    r.Header,
		BodyLength: n,
		BodySHA256: hex.EncodeToString(hash.Sum(nil)),
	})
}

func delay(w http.ResponseWriter, r *http.Request) {
	ms, err := intParam(r, "ms", 0, maxDelayMS)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The server only notices a disconnected client once the body has been
	// read, so drain it first.
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		slog.Warn("delay: read body", "error", err)
		writeError(w, http.StatusBadRequest, "could not read body")
		return
	}
	select {
	case <-time.After(time.Duration(ms) * time.Millisecond):
		writeJSON(w, http.StatusOK, map[string]int{"delayed_ms": ms})
	case <-r.Context().Done():
		// The caller has gone, so there is nobody to answer.
	}
}

func (h *handler) fail(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	if key == "" || len(key) > maxKeyLen {
		writeError(w, http.StatusBadRequest, "key must be 1 to "+strconv.Itoa(maxKeyLen)+" bytes")
		return
	}
	times, err := intParam(r, "times", 0, 1_000_000)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.mu.Lock()
	sent, known := h.fails[key]
	failNow := sent < times
	full := failNow && !known && len(h.fails) >= maxFailKeys
	if failNow && !full {
		h.fails[key] = sent + 1
	}
	h.mu.Unlock()

	switch {
	case full:
		writeError(w, http.StatusInsufficientStorage, "too many fail keys; restart the backend")
	case failNow:
		writeError(w, http.StatusServiceUnavailable, "planned failure")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

// stream sends mb MiB of the byte 'x', reusing one buffer.
func stream(w http.ResponseWriter, r *http.Request) {
	mb, err := intParam(r, "mb", 0, maxStreamMiB)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	chunk := bytes.Repeat([]byte{'x'}, 32<<10)
	rc := http.NewResponseController(w)
	for range mb * (1 << 20 / len(chunk)) {
		if _, err := w.Write(chunk); err != nil {
			slog.Debug("stream: write", "error", err) // the client went away
			return
		}
		if err := rc.Flush(); err != nil {
			slog.Debug("stream: flush", "error", err)
			return
		}
	}
}

// intParam reads a required whole number in [min, max] from the query.
func intParam(r *http.Request, name string, min, max int) (int, error) {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || n < min || n > max {
		return 0, errors.New(name + " must be a whole number from " + strconv.Itoa(min) + " to " + strconv.Itoa(max))
	}
	return n, nil
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("write response", "error", err) // status is already sent
	}
}
