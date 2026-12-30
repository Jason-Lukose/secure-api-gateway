package webhook

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// run starts the worker and returns a function that stops it and waits.
func run(t *testing.T, w *Worker) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	return func() { cancel(); <-done }
}

// hang answers only when the attempt is given up.
func hang(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func jobs(t *testing.T, n int, endpoint func(int) string) []Job {
	t.Helper()
	all := make([]Job, n)
	for i := range all {
		all[i] = testJob(t, "http://partner.test")
		all[i].DeliveryID = strconv.Itoa(i)
		// The secret is bound to ep_1, so keep it and tell endpoints apart by URL.
		all[i].URL = "http://" + endpoint(i) + ".test"
		all[i].Sealed[0].Sealed = seal(t, testSealer(t, testKey(1)), "acme", endpoint(i), "sec_a", vectorSecret)
		all[i].EndpointID = endpoint(i)
	}
	return all
}

func TestRetrySchedule(t *testing.T) {
	want := []time.Duration{
		5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute, time.Hour, 4 * time.Hour, 10 * time.Hour,
	}
	var total time.Duration
	for i, base := range want {
		lowest, highest := base*2, time.Duration(0)
		for range 1000 {
			d := retryAfter(i + 1)
			lowest, highest = min(lowest, d), max(highest, d)
		}
		if lowest < base*8/10 || highest > base*12/10 || lowest > base*85/100 || highest < base*115/100 {
			t.Errorf("try %d: between %s and %s, want %s give or take 20%%", i+1, lowest, highest, base)
		}
		total += base
	}
	if total < 15*time.Hour || total > 16*time.Hour {
		t.Errorf("the waits add up to %s", total)
	}
	for _, try := range []int{0, 8, 9, 1000} {
		if d := retryAfter(try); d != 0 {
			t.Errorf("try %d: %s, want no retry", try, d)
		}
	}
}

func TestRetryFollowsTryNotAttempt(t *testing.T) {
	w, _ := newTestWorker(t, &fakeQueue{})
	w.rt = roundTrip(func(*http.Request) (*http.Response, error) { return answer(500) })
	j := testJob(t, "http://partner.test")
	j.Try, j.Attempt = 1, 20 // just replayed
	if r := deliver(t, w, j); r.Retry < 4*time.Second || r.Retry > 6*time.Second {
		t.Errorf("first try: retry in %s", r.Retry)
	}
	j.Try = 8
	if r := deliver(t, w, j); r.Retry != 0 || r.Outcome != OutcomeStatus {
		t.Errorf("last try: %+v", r)
	}
}

func TestAttemptHasTenSecondsInTotal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, _ := newTestWorker(t, &fakeQueue{})
		w.rt = roundTrip(hang)
		r := deliver(t, w, testJob(t, "http://partner.test"))
		if r.Outcome != OutcomeTimeout || r.Duration != 10*time.Second || r.Retry == 0 {
			t.Errorf("%+v", r)
		}
	})
}

func TestTransportSettings(t *testing.T) {
	w, _ := newTestWorker(t, &fakeQueue{})
	tr := w.rt.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableKeepAlives || !tr.ForceAttemptHTTP2 || !tr.DisableCompression {
		t.Error("connection settings")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("TLS settings are weak")
	}
	if tr.TLSHandshakeTimeout != 10*time.Second || tr.MaxResponseHeaderBytes <= 0 || tr.MaxResponseHeaderBytes > 64<<10 {
		t.Error("a limit is missing")
	}
}

func TestS18_ConcurrencyIsCapped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{pending: jobs(t, 200, func(i int) string { return "ep-" + strconv.Itoa(i) })}
		w, _ := newTestWorker(t, q)
		var running, most atomic.Int32
		w.rt = roundTrip(func(r *http.Request) (*http.Response, error) {
			n := running.Add(1)
			for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
			}
			defer running.Add(-1)
			time.Sleep(3 * time.Second)
			return answer(200)
		})
		stop := run(t, w)
		time.Sleep(time.Minute)
		stop()

		if most.Load() != 64 || len(q.done()) != 200 {
			t.Errorf("at most %d at once, %d finished", most.Load(), len(q.done()))
		}
		free := 64
		for i, c := range q.claims {
			if c.limit < 1 || c.limit > free || c.perEndpoint != 4 || c.perTenant != 16 || c.lease != time.Minute {
				t.Fatalf("claim %d: %+v", i, c)
			}
		}
		for _, f := range q.finishes {
			if f.minFailures != 20 || f.disableAfter != 24*time.Hour || !f.hasDeadline {
				t.Fatalf("finish: %+v", f)
			}
		}
	})
}

// A claim asks only for the slots that are free.
func TestNeverClaimsMoreThanTheFreeSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{pending: jobs(t, 10, func(i int) string { return "ep-" + strconv.Itoa(i) })}
		w, _ := newTestWorker(t, q)
		w.rt = roundTrip(hang)
		stop := run(t, w)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		q.set(func() {
			if last := q.claims[len(q.claims)-1]; last.limit != 54 {
				t.Errorf("with 10 running it asked for %d", last.limit)
			}
		})
		stop()
	})
}

func TestS18_SlowEndpointDoesNotDelayOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The slow endpoint's backlog comes first.
		pending := jobs(t, 300, func(i int) string {
			if i < 200 {
				return "slow"
			}
			return "fast-" + strconv.Itoa(i%3)
		})
		q := &fakeQueue{pending: pending}
		w, _ := newTestWorker(t, q)
		w.rt = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "slow.test" {
				return hang(r)
			}
			time.Sleep(10 * time.Millisecond)
			return answer(200)
		})
		start := time.Now()
		stop := run(t, w)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		fast := 0
		for _, f := range q.done() {
			if f.job.EndpointID != "slow" {
				fast++
			}
		}
		// Sooner than one poll a second: 12 at a time would otherwise take 9 s.
		if fast != 100 || time.Since(start) > 5*time.Second {
			t.Errorf("%d of 100 fast deliveries after %s", fast, time.Since(start))
		}
		stop()
	})
}

func TestPollingWhenIdleAndBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{}
		w, _ := newTestWorker(t, q)
		w.rt = roundTrip(hang)
		stop := run(t, w)
		time.Sleep(10*time.Second - time.Millisecond)
		q.set(func() {
			if n := len(q.claims); n != 10 {
				t.Errorf("%d claims in 10 idle seconds", n)
			}
			q.claims = nil
			q.pending = jobs(t, 1, func(int) string { return "ep" })
		})
		start := time.Now()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		q.set(func() {
			if len(q.claims) < 2 || q.claims[1].at.Sub(q.claims[0].at) != 100*time.Millisecond {
				t.Errorf("after work was found it did not poll sooner: %d claims since %s", len(q.claims), start)
			}
		})
		stop()
	})
}

func TestShutdownFinishesRunningAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{pending: jobs(t, 2, func(i int) string { return "ep-" + strconv.Itoa(i) })}
		w, _ := newTestWorker(t, q)
		w.rt = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "ep-0.test" {
				return hang(r)
			}
			select {
			case <-time.After(3 * time.Second):
				return answer(200)
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		})
		start := time.Now()
		stop := run(t, w)
		time.Sleep(time.Second)
		claims := 0
		q.set(func() {
			claims = len(q.claims)
			q.pending = jobs(t, 1, func(int) string { return "late" })
		})
		stop()

		if d := time.Since(start); d != 10*time.Second {
			t.Errorf("stopped after %s, want when the slowest attempt ends", d)
		}
		done := q.done()
		if len(done) != 2 || done[0].result.Outcome != "" || done[1].result.Outcome != OutcomeTimeout {
			t.Fatalf("finished: %+v", done)
		}
		for _, f := range done {
			if f.ctxErr != nil || !f.hasDeadline {
				t.Errorf("recorded with a context that is %v", f.ctxErr)
			}
		}
		if len(q.claims) != claims {
			t.Error("claimed after shutdown began")
		}
	})
}

// The queue may already have leased the rows when shutdown begins, so the claim
// is finished and its jobs are sent.
func TestShutdownDuringAClaimStillSends(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		q := &fakeQueue{pending: jobs(t, 1, func(int) string { return "ep" })}
		q.onClaim = func(claimCtx context.Context) {
			cancel()
			if _, bounded := claimCtx.Deadline(); !bounded || claimCtx.Err() != nil {
				t.Errorf("claim context: bounded %v, %v", bounded, claimCtx.Err())
			}
		}
		w, _ := newTestWorker(t, q)
		w.rt = roundTrip(func(*http.Request) (*http.Response, error) { return answer(200) })
		w.Run(ctx)
		if len(q.done()) != 1 || len(q.claims) != 1 {
			t.Errorf("%d finished after %d claims", len(q.done()), len(q.claims))
		}
	})
}

func TestQueueOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{claimErr: errors.New("database is down")}
		w, logs := newTestWorker(t, q)
		w.rt = roundTrip(func(*http.Request) (*http.Response, error) { return answer(200) })
		stop := run(t, w)
		defer stop()

		time.Sleep(10 * time.Minute)
		synctest.Wait()
		q.set(func() {
			// 1, 2, 4, 8, 16 s, then every 30 s.
			if n := len(q.claims); n < 20 || n > 30 {
				t.Errorf("%d claims in 10 minutes of outage", n)
			}
			q.claimErr, q.finishErr = nil, errors.New("finish is down")
			q.pending = jobs(t, 3, func(int) string { return "ep" })
		})
		if n := strings.Count(logs.String(), "webhook queue is failing"); n != 1 {
			t.Errorf("claim failure logged %d times", n)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if out := logs.String(); strings.Count(out, "webhook queue works again") != 1 ||
			strings.Count(out, "webhook queue is failing") != 2 {
			t.Errorf("want one recovery and one finish failure:\n%s", out)
		}
		q.set(func() {
			q.finishErr = nil
			q.pending = jobs(t, 1, func(int) string { return "ep" })
		})
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if len(q.done()) != 4 || strings.Count(logs.String(), "webhook queue works again") != 2 {
			t.Errorf("did not recover: %d finished\n%s", len(q.done()), logs)
		}
	})
}

// Finished attempts must not turn an outage into a stream of claims.
func TestFinishedAttemptsDoNotHurryAFailingQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{pending: jobs(t, 40, func(i int) string { return "ep-" + strconv.Itoa(i) })}
		w, _ := newTestWorker(t, q)
		var n atomic.Int32
		w.rt = roundTrip(func(*http.Request) (*http.Response, error) {
			time.Sleep(time.Duration(n.Add(1)) * 200 * time.Millisecond)
			return answer(200)
		})
		stop := run(t, w)
		synctest.Wait()
		q.set(func() { q.claimErr = errors.New("down"); q.claims = nil })
		time.Sleep(8 * time.Second)
		synctest.Wait()
		q.set(func() {
			if len(q.claims) > 5 {
				t.Errorf("%d claims in 8 s of outage", len(q.claims))
			}
		})
		stop()
	})
}

func TestPanicDoesNotStopTheWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{pending: jobs(t, 3, func(i int) string { return "ep-" + strconv.Itoa(i) })}
		q.onFinish = func(j Job) {
			if j.EndpointID == "ep-1" {
				panic("panic-marker in finish")
			}
		}
		w, logs := newTestWorker(t, q)
		w.rt = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "ep-0.test" {
				panic("panic-marker in send")
			}
			return answer(200)
		})
		stop := run(t, w)
		time.Sleep(2 * time.Second)
		q.set(func() { q.pending = jobs(t, 1, func(int) string { return "after" }) })
		time.Sleep(2 * time.Second)
		stop()

		results := map[string]Result{}
		for _, f := range q.done() {
			results[f.job.EndpointID] = f.result
		}
		if r := results["ep-0"]; r.Outcome != OutcomeInternal || r.Retry == 0 {
			t.Errorf("panicked attempt: %+v", r)
		}
		if _, ok := results["after"]; !ok {
			t.Error("no delivery after the panics")
		}
		if out := logs.String(); strings.Count(out, "panic in the webhook worker") != 2 || strings.Contains(out, "panic-marker") {
			t.Errorf("log:\n%s", out)
		}
	})
}

func TestPurge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{}
		// The first purge hangs until it is cut off.
		var calls atomic.Int32
		q.onPurge = func(ctx context.Context) {
			if calls.Add(1) == 1 {
				<-ctx.Done()
			}
		}
		w, logs := newTestWorker(t, q)
		w.rt = roundTrip(func(*http.Request) (*http.Response, error) { return answer(200) })
		stop := run(t, w)
		q.set(func() { q.pending = jobs(t, 1, func(int) string { return "ep" }) })
		time.Sleep(2 * time.Second)
		if len(q.done()) != 1 {
			t.Error("a slow purge blocked deliveries")
		}
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		q.set(func() {
			if len(q.purges) != 4 || q.purges[0] != 30*24*time.Hour {
				t.Errorf("purges: %v", q.purges)
			}
			q.purgeErr = errors.New("purge is down")
		})
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		stop()
		if n := strings.Count(logs.String(), `"operation":"purge"`); n != 1 {
			t.Errorf("want repeated purge failures logged once, got %d:\n%s", n, logs)
		}
	})
}

func TestShutdownCutsOffAPurge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &fakeQueue{onPurge: func(ctx context.Context) { <-ctx.Done() }}
		w, logs := newTestWorker(t, q)
		stop := run(t, w)
		time.Sleep(time.Second)
		start := time.Now()
		stop()
		if time.Since(start) != 0 || logs.String() != "" {
			t.Errorf("took %s; log: %s", time.Since(start), logs)
		}
	})
}
