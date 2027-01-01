package traffic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// memory is a sink that adds rows up, as the database does.
type memory struct {
	mu    sync.Mutex
	err   error
	calls int
	rows  map[string]Row
	hang  bool
}

func (m *memory) AddTraffic(ctx context.Context, rows []Row) error {
	if m.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return m.err
	}
	if m.rows == nil {
		m.rows = map[string]Row{}
	}
	for _, r := range rows {
		k := fmt.Sprint(r.Tenant, "/", r.Route, "/", r.Minute.Unix())
		sum := m.rows[k]
		sum.Requests += r.Requests
		sum.Errors += r.Errors
		sum.Refused += r.Refused
		sum.Limited += r.Limited
		for i, n := range r.Latency {
			sum.Latency[i] += n
		}
		m.rows[k] = sum
	}
	return nil
}

func (m *memory) total() (sum Row) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rows {
		sum.Requests += r.Requests
		sum.Errors += r.Errors
		sum.Refused += r.Refused
		sum.Limited += r.Limited
		for i, n := range r.Latency {
			sum.Latency[i] += n
		}
	}
	return sum
}

func (m *memory) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func TestS30_CountsAreExact(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &memory{}
		r := NewRecorder(sink, slog.New(slog.DiscardHandler))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				for i := range 1000 {
					r.Record("acme", "orders", 200, false, time.Millisecond)
					r.Record("acme", "orders", 404, false, 3*time.Millisecond)
					r.Record("acme", "orders", 429, true, 0)
					r.Record("acme", "orders", 502, false, time.Minute)
					if i%100 == 0 {
						time.Sleep(3 * time.Second) // saves happen in between
					}
				}
			})
		}
		wg.Wait()
		cancel()
		<-done // the last save
		want := Row{Requests: 40000, Errors: 10000, Refused: 10000, Limited: 10000}
		want.Latency[0], want.Latency[2], want.Latency[len(BoundsMS)] = 20000, 10000, 10000
		if got := sink.total(); got != want {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
		if sink.calls < 3 {
			t.Errorf("only %d saves in 30 seconds", sink.calls)
		}
	})
}

// A database that is down for hours, with more routes than anyone has.
func TestS30_CountsAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		sink := &memory{err: errors.New("database is down")}
		r := NewRecorder(sink, slog.New(slog.NewTextHandler(&logs, nil)))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		size := func() (int, int, int) {
			r.mu.Lock()
			defer r.mu.Unlock()
			n := 0
			for _, m := range r.minutes {
				n += len(m)
			}
			return len(r.minutes), n, r.rows
		}
		const minutes = 3 * maxMinutes
		for range minutes {
			for range 10 {
				r.Record("acme", "orders", 200, false, time.Millisecond)
			}
			time.Sleep(time.Minute)
		}
		synctest.Wait() // the save that is due now
		if m, n, counted := size(); m != maxMinutes || n != counted {
			t.Fatalf("keeps %d minutes, %d rows, counted %d", m, n, counted)
		}
		for i := range maxRows + 1000 {
			r.Record("acme", fmt.Sprint("route-", i), 200, false, time.Millisecond)
		}
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if _, n, counted := size(); n != maxRows || n != counted {
			t.Fatalf("keeps %d rows, counted %d", n, counted)
		}
		sink.fail(nil)
		time.Sleep(saveEvery)
		cancel()
		<-done
		// Every request was either saved once or reported as dropped.
		dropped := int64(0)
		for line := range strings.Lines(logs.String()) {
			var n int64
			if _, rest, ok := strings.Cut(line, "were dropped\" requests="); ok {
				_, _ = fmt.Sscan(rest, &n)
				dropped += n
			}
		}
		const sent = minutes*10 + maxRows + 1000
		if saved := sink.total().Requests; saved+dropped != sent || dropped == 0 || saved < maxRows/2 {
			t.Errorf("saved %d and dropped %d of %d", saved, dropped, sent)
		}
		if n := strings.Count(logs.String(), "cannot save"); n != 1 {
			t.Errorf("%d log lines about one outage", n)
		}
	})
}

func TestS30_RecordNeverWaitsForTheSink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &memory{hang: true}
		r := NewRecorder(sink, slog.New(slog.DiscardHandler))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		time.Sleep(saveEvery)
		synctest.Wait() // a save is hanging now
		r.Record("acme", "orders", 200, false, 0)
		time.Sleep(saveEvery)
		synctest.Wait()
		begin := time.Now()
		for range 100 {
			r.Record("acme", "orders", 200, false, 0)
		}
		if took := time.Since(begin); took != 0 {
			t.Errorf("Record waited %v", took)
		}
		cancel()
		<-done
		if took := time.Since(begin); took > 2*saveTimeout {
			t.Errorf("shutdown took %v", took)
		}
	})
}

func BenchmarkRecord(b *testing.B) {
	r := NewRecorder(&memory{}, slog.New(slog.DiscardHandler))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r.Record("acme", "orders", 200, false, 3*time.Millisecond)
		}
	})
}
