// Command summary turns raw k6 results into a Markdown table of medians.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

type run struct {
	Requests float64 `json:"requests"`
	Rate     float64 `json:"rate"`
	Failed   float64 `json:"failed"`
	Dropped  float64 `json:"dropped"`
	Med      float64 `json:"med_ms"`
	P95      float64 `json:"p95_ms"`
	P99      float64 `json:"p99_ms"`
}

func main() {
	if len(os.Args) != 2 {
		fail(fmt.Errorf("usage: summary <results directory>"))
	}
	fmt.Println("| Target | Run | Requests | Rate/s | Failed | Dropped | p50 ms | p95 ms | p99 ms |")
	fmt.Println("|---|---|---|---|---|---|---|---|---|")
	direct := load(os.Args[1], "direct")
	var added string
	for _, target := range []string{"gateway", "key"} {
		r := load(os.Args[1], target)
		added += fmt.Sprintf("\nAdded by `%s` (difference of medians): p50 **%.3f ms**, p95 **%.3f ms**, p99 **%.3f ms**\n",
			target, r.Med-direct.Med, r.P95-direct.P95, r.P99-direct.P99)
	}
	fmt.Print(added)
}

// load prints every run for one target and returns the median of each metric.
func load(dir, target string) run {
	files, err := filepath.Glob(filepath.Join(dir, target+"-*.json"))
	if err != nil {
		fail(err)
	}
	if len(files) < 3 {
		fail(fmt.Errorf("%s: %d runs, need at least 3", target, len(files)))
	}
	runs := make([]run, 0, len(files))
	for i, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // path comes from our own script
		if err != nil {
			fail(err)
		}
		var r run
		if err := json.Unmarshal(raw, &r); err != nil {
			fail(fmt.Errorf("%s: %w", f, err))
		}
		if r.Failed > 0 || r.Dropped > 0 || r.Requests == 0 {
			fail(fmt.Errorf("%s: %.0f failed, %.0f dropped of %.0f requests; its latency means nothing", f, r.Failed, r.Dropped, r.Requests))
		}
		row(target, fmt.Sprint(i+1), r)
		runs = append(runs, r)
	}
	m := run{
		Requests: median(runs, func(r run) float64 { return r.Requests }),
		Rate:     median(runs, func(r run) float64 { return r.Rate }),
		Failed:   median(runs, func(r run) float64 { return r.Failed }),
		Dropped:  median(runs, func(r run) float64 { return r.Dropped }),
		Med:      median(runs, func(r run) float64 { return r.Med }),
		P95:      median(runs, func(r run) float64 { return r.P95 }),
		P99:      median(runs, func(r run) float64 { return r.P99 }),
	}
	row(target, "**median**", m)
	return m
}

func row(target, name string, r run) {
	fmt.Printf("| %s | %s | %.0f | %.0f | %.0f | %.0f | %.3f | %.3f | %.3f |\n",
		target, name, r.Requests, r.Rate, r.Failed, r.Dropped, r.Med, r.P95, r.P99)
}

func median(runs []run, get func(run) float64) float64 {
	v := make([]float64, len(runs))
	for i, r := range runs {
		v[i] = get(r)
	}
	slices.Sort(v)
	if n := len(v); n%2 == 0 {
		return (v[n/2-1] + v[n/2]) / 2
	}
	return v[len(v)/2]
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "summary:", err)
	os.Exit(1)
}
