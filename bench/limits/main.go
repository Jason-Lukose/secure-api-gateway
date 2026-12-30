// Command limits sends more requests than a limit allows, spread over several
// gateways, and compares what was allowed with the configured rate.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	drain   = 5 * time.Second // uses up the first burst; not counted
	measure = 30 * time.Second
	allowed = 1.0 // percent
)

type result struct {
	ok, limited, other atomic.Int64
	perInstance        [3]atomic.Int64
}

func main() {
	gateways := os.Args[1:]
	if len(gateways) != 3 {
		fmt.Fprintln(os.Stderr, "usage: limits <gateway URL> x3, with KEY set")
		os.Exit(2)
	}
	// Each limit has its own counter, so the three runs do not affect each other.
	limits := []int{1500, 3000, 6000}
	results := make([]*result, len(limits))
	var wg sync.WaitGroup
	for i, l := range limits {
		results[i] = &result{}
		wg.Go(func() { run(gateways, l, results[i]) })
	}
	wg.Wait()

	fmt.Printf("One client, %v measured after its first burst was used up. It sent 1.5 times its limit, taking turns between instances.\n\n", measure)
	fmt.Println("| Limit per minute | Sent | Allowed | Expected | Error | Limited (429) | Other | Allowed by each instance |")
	fmt.Println("|---|---|---|---|---|---|---|---|")
	failed := false
	for i, l := range limits {
		r := results[i]
		want := float64(l) * measure.Minutes()
		off := (float64(r.ok.Load()) - want) / want * 100
		failed = failed || off > allowed || off < -allowed || r.other.Load() > 0
		fmt.Printf("| %d | %d | %d | %.0f | %+.2f%% | %d | %d | %d, %d, %d |\n", l, r.ok.Load()+r.limited.Load()+r.other.Load(), r.ok.Load(), want, off,
			r.limited.Load(), r.other.Load(), r.perInstance[0].Load(), r.perInstance[1].Load(), r.perInstance[2].Load())
	}
	if failed {
		fmt.Printf("\n**FAILED**: a run was off by more than %.0f%%, or had errors.\n", allowed)
		os.Exit(1)
	}
	fmt.Printf("\nEvery run is within %.0f%%.\n", allowed)
}

func run(gateways []string, perMinute int, r *result) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
	ticker := time.NewTicker(time.Minute * 2 / time.Duration(perMinute*3))
	defer ticker.Stop()
	start := time.Now()
	var wg sync.WaitGroup
	defer wg.Wait()
	for n := 0; ; n++ {
		at := (<-ticker.C).Sub(start)
		if at >= drain+measure {
			return
		}
		instance := n % len(gateways)
		wg.Go(func() {
			status := send(client, fmt.Sprintf("%s/limit/%d/ok", gateways[instance], perMinute))
			if at < drain {
				return
			}
			switch status {
			case http.StatusOK:
				r.ok.Add(1)
				r.perInstance[instance].Add(1)
			case http.StatusTooManyRequests:
				r.limited.Add(1)
			default:
				r.other.Add(1)
			}
		})
	}
}

func send(client *http.Client, url string) int {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil) //nolint:gosec // our own script chooses the URL
	if err != nil {
		return 0
	}
	req.Host = "api.bench.test"
	req.Header.Set("X-API-Key", os.Getenv("KEY"))
	res, err := client.Do(req) //nolint:gosec // our own script chooses the URL
	if err != nil {
		return 0
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}
