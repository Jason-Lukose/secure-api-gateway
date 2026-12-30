package main

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/traffic"
)

type sinkFunc func([]traffic.Row) error

func (f sinkFunc) AddTraffic(_ context.Context, rows []traffic.Row) error { return f(rows) }

func TestS30_StoppingSavesTheLastCounts(t *testing.T) {
	var saved int64
	src := &source{sink: sinkFunc(func(rows []traffic.Row) error { saved += rows[0].Requests; return nil })}
	rec, stop := src.count(slog.New(slog.DiscardHandler))
	rec.Record("acme", "orders", 200, false, time.Millisecond)
	stop() // returns only after the last save
	if saved != 1 {
		t.Errorf("saved %d requests, want 1", saved)
	}
	if rec, stop := (&source{}).count(nil); rec != nil {
		t.Error("counts without a place to save them")
	} else {
		stop()
	}
}
