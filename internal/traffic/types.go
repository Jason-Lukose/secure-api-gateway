// Package traffic counts requests per minute for the console's charts (S-30).
package traffic

import (
	"context"
	"time"
)

// BoundsMS are the upper bounds of the latency buckets in milliseconds. One more
// bucket holds everything slower. Stored counts depend on them: never change the
// list, only the reader.
var BoundsMS = [...]float64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000}

// Row holds the counts of one route in one minute, from one gateway instance since
// its last flush. The store adds them to what is there.
type Row struct {
	Tenant, Route string // Route "_gateway" is the webhook API
	Minute        time.Time
	Requests      int64
	Errors        int64 // 5xx
	Refused       int64 // 4xx, without Limited
	Limited       int64 // refused by our rate limit
	Latency       [len(BoundsMS) + 1]int64
}

// Sink stores rows. Rows of tenants or routes that are gone are dropped silently.
type Sink interface {
	AddTraffic(ctx context.Context, rows []Row) error
}
