package main

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The cap has its own tests. This one proves that the running program uses it.
func TestS02_RunningGatewayCapsEachAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	text, err := os.ReadFile("../../config/routes.yaml")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "routes.yaml")
	if err := os.WriteFile(file, []byte(strings.Replace(string(text), "127.0.0.1:8080", addr, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), os.Args[0])
	cmd.Env = append(os.Environ(), "RUN_GATEWAY=1", "GATEWAY_CONFIG="+file, "GATEWAY_MAX_CONNECTIONS_PER_ADDRESS=2")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()
	// served says whether the gateway answers on a new connection, which stays open.
	served := func() bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(c, "GET /none HTTP/1.1\r\nHost: x.test\r\n\r\n")
		n, _ := c.Read(make([]byte, 1))
		return n == 1
	}
	for end := time.Now().Add(10 * time.Second); !served(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the gateway did not start")
		}
	}
	if second, third := served(), served(); !second || third {
		t.Errorf("second connection served: %v, third: %v; the cap is two", second, third)
	}
}

func TestCloudRunShutdownIsShort(t *testing.T) {
	for cloud, limit := range map[bool]time.Duration{true: 8 * time.Second, false: 30 * time.Second} {
		shutdown, cutoff := graces(cloud)
		if total := shutdown + 2*cutoff; total > limit || shutdown <= 0 || cutoff <= 0 {
			t.Errorf("Cloud Run %v: %v and twice %v", cloud, shutdown, cutoff)
		}
	}
}
