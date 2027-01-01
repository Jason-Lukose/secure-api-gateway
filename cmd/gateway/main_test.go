package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/Jason-Lukose/secure-api-gateway/internal/observe"
)

func TestS29_RequestCutOffByShutdownIsLogged(t *testing.T) {
	var out bytes.Buffer // slog serializes writes; read only after serve returns
	log := slog.New(slog.NewJSONHandler(&out, nil))
	started := make(chan struct{})
	h := observe.Middleware(log, noop.NewTracerProvider(), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}), nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, func() {}, &http.Server{Handler: h, ReadHeaderTimeout: time.Second}, ln, 50*time.Millisecond, cutoffGrace, log)
	}()
	go func() {
		if res, err := http.Get("http://" + ln.Addr().String() + "/slow"); err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}
	}()
	<-started
	cancel()
	if err := <-done; err == nil {
		t.Error("serve hid the fact that a request was cut off")
	}
	if !strings.Contains(out.String(), `"path":"/slow"`) {
		t.Errorf("no access log line for the request:\n%s", out.String())
	}
}
