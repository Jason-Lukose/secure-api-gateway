package traffic

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

const (
	saveEvery   = 10 * time.Second
	saveTimeout = 5 * time.Second // also bounds the last save, at shutdown
	batchRows   = 1000            // rows in one call to the sink

	// Limits on what is kept while the sink fails. A row takes about 250 bytes,
	// so this is at most some 12 MB, and twice that while a save is running.
	maxMinutes = 60
	maxRows    = 50_000
)

type routeKey struct{ tenant, route string }

// table holds rows by minute, so that the oldest minute is cheap to drop.
type table map[int64]map[routeKey]*Row

// Recorder counts requests in memory and saves the counts in the background.
type Recorder struct {
	sink Sink
	log  *slog.Logger

	mu      sync.Mutex
	minutes table
	rows    int
	lost    int64 // requests whose counts were dropped since the last log line
	failing bool  // used only by save
}

// NewRecorder returns a Recorder. Nothing is saved until Run.
func NewRecorder(sink Sink, log *slog.Logger) *Recorder {
	return &Recorder{sink: sink, log: log, minutes: table{}}
}

// Record counts one finished request. It never waits for the sink. Only pass
// configured routes: each route takes memory and a stored row (T-80).
func (r *Recorder) Record(tenant, route string, status int, limited bool, d time.Duration) {
	minute := time.Now().Unix() / 60
	bucket := bucketOf(d)

	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.row(minute, routeKey{tenant, route})
	if row == nil {
		r.lost++
		return
	}
	row.Requests++
	row.Latency[bucket]++
	switch {
	case limited:
		row.Limited++
	case status >= 500:
		row.Errors++
	case status >= 400:
		row.Refused++
	}
}

func bucketOf(d time.Duration) int {
	ms := float64(d) / float64(time.Millisecond)
	for i, bound := range BoundsMS {
		if ms <= bound {
			return i
		}
	}
	return len(BoundsMS)
}

// row finds or adds a row, or returns nil when there is no room. Hold mu.
func (r *Recorder) row(minute int64, k routeKey) *Row {
	if row := r.minutes[minute][k]; row != nil {
		return row
	}
	if r.minutes[minute] == nil {
		if len(r.minutes) >= maxMinutes && !r.dropOldest(minute) {
			return nil
		}
		r.minutes[minute] = map[routeKey]*Row{}
	}
	if r.rows >= maxRows && !r.dropOldest(minute) {
		return nil
	}
	row := &Row{Tenant: k.tenant, Route: k.route, Minute: time.Unix(minute*60, 0).UTC()}
	r.minutes[minute][k] = row
	r.rows++
	return row
}

// dropOldest makes room by forgetting the oldest minute before the given one.
func (r *Recorder) dropOldest(before int64) bool {
	oldest := before
	for m := range r.minutes {
		oldest = min(oldest, m)
	}
	if oldest == before {
		return false
	}
	for _, row := range r.minutes[oldest] {
		r.lost += row.Requests
	}
	r.rows -= len(r.minutes[oldest])
	delete(r.minutes, oldest)
	return true
}

// Run saves the counts every 10 seconds, and once more when ctx ends. End ctx
// only after the last request, and wait for Run to return.
func (r *Recorder) Run(ctx context.Context) {
	ticker := time.NewTicker(saveEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.save(context.WithoutCancel(ctx))
			return
		case <-ticker.C:
			// Not cut short by ctx: a save stopped halfway may have been stored,
			// and the last save would then count it again.
			r.save(context.WithoutCancel(ctx))
		}
	}
}

// save moves all counts to the sink. Batches that fail go back and are tried
// again. If the sink stored a batch but its answer was lost, that batch counts
// twice; nothing here can tell the two cases apart.
func (r *Recorder) save(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, saveTimeout)
	defer cancel()

	r.mu.Lock()
	taken, n := r.minutes, r.rows
	r.minutes, r.rows = table{}, 0
	r.mu.Unlock()

	rows := make([]Row, 0, n)
	for _, m := range taken {
		for _, row := range m {
			rows = append(rows, *row)
		}
	}
	// One order everywhere, so that two gateways saving at once cannot deadlock
	// in the database. Oldest first, because those are dropped first.
	slices.SortFunc(rows, func(a, b Row) int {
		return cmp.Or(a.Minute.Compare(b.Minute), cmp.Compare(a.Tenant, b.Tenant), cmp.Compare(a.Route, b.Route))
	})
	var err error
	for len(rows) > 0 {
		batch := rows[:min(batchRows, len(rows))]
		if err = r.sink.AddTraffic(ctx, batch); err != nil {
			break // the sink is down; do not wait for it once for each batch
		}
		rows = rows[len(batch):]
	}
	lost := r.putBack(rows)

	switch {
	case err != nil && !r.failing:
		r.log.Error("cannot save traffic counts; keeping them to try again", "error", err.Error())
	case err == nil && r.failing:
		r.log.Info("saving traffic counts works again")
	}
	r.failing = err != nil
	if lost > 0 {
		r.log.Warn("traffic counts were dropped", "requests", lost)
	}
}

// putBack merges unsaved rows with what was counted meanwhile. It returns how
// many requests were dropped since the last call.
func (r *Recorder) putBack(rows []Row) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, old := range slices.Backward(rows) { // newest first: they matter most
		row := r.row(old.Minute.Unix()/60, routeKey{old.Tenant, old.Route})
		if row == nil {
			r.lost += old.Requests
			continue
		}
		row.Requests += old.Requests
		row.Errors += old.Errors
		row.Refused += old.Refused
		row.Limited += old.Limited
		for i, n := range old.Latency {
			row.Latency[i] += n
		}
	}
	lost := r.lost
	r.lost = 0
	return lost
}
