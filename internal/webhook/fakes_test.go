package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
)

type claimCall struct {
	limit, perEndpoint, perTenant int
	lease                         time.Duration
	at                            time.Time
}

type finished struct {
	job          Job
	result       Result
	ctxErr       error
	hasDeadline  bool
	minFailures  int
	disableAfter time.Duration
	at           time.Time
}

// fakeQueue hands out pending jobs, honouring the limit for each endpoint.
type fakeQueue struct {
	mu       sync.Mutex
	pending  []Job
	running  map[string]int
	claims   []claimCall
	finishes []finished
	purges   []time.Duration

	claimErr, finishErr, purgeErr error
	onClaim                       func(context.Context)
	onFinish                      func(Job)
	onPurge                       func(context.Context)
}

func (q *fakeQueue) set(change func()) {
	q.mu.Lock()
	defer q.mu.Unlock()
	change()
}

func (q *fakeQueue) Claim(ctx context.Context, limit, perEndpoint, perTenant int, lease time.Duration) ([]Job, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.claims = append(q.claims, claimCall{limit, perEndpoint, perTenant, lease, time.Now()})
	if q.onClaim != nil {
		q.onClaim(ctx)
	}
	if q.claimErr != nil {
		return nil, q.claimErr
	}
	if q.running == nil {
		q.running = map[string]int{}
	}
	var jobs, rest []Job
	for _, j := range q.pending {
		if len(jobs) < limit && q.running[j.EndpointID] < perEndpoint {
			q.running[j.EndpointID]++
			jobs = append(jobs, j)
		} else {
			rest = append(rest, j)
		}
	}
	q.pending = rest
	return jobs, nil
}

func (q *fakeQueue) Finish(ctx context.Context, j Job, r Result, minFailures int, disableAfter time.Duration) error {
	q.mu.Lock()
	_, hasDeadline := ctx.Deadline()
	q.finishes = append(q.finishes, finished{j, r, ctx.Err(), hasDeadline, minFailures, disableAfter, time.Now()})
	q.running[j.EndpointID]--
	onFinish, err := q.onFinish, q.finishErr
	q.mu.Unlock()
	if onFinish != nil {
		onFinish(j)
	}
	return err
}

func (q *fakeQueue) Purge(ctx context.Context, keep time.Duration) error {
	q.mu.Lock()
	q.purges = append(q.purges, keep)
	onPurge, err := q.onPurge, q.purgeErr
	q.mu.Unlock()
	if onPurge != nil {
		onPurge(ctx)
	}
	return err
}

func (q *fakeQueue) done() []finished {
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]finished(nil), q.finishes...)
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// roundTrip replaces the network.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: http.NoBody}, nil
}

func loopbackDial() func(time.Duration) *net.Dialer {
	return netguard.New([]netguard.Allowed{{Prefix: netip.MustParsePrefix("127.0.0.1/32")}}).Dialer
}

// newTestWorker may reach 127.0.0.1 over http or https.
func newTestWorker(t *testing.T, q Queue) (*Worker, *safeBuffer) {
	t.Helper()
	logs := &safeBuffer{}
	w := NewWorker(q, testSealer(t, testKey(1)), loopbackDial(),
		slog.New(slog.NewJSONHandler(logs, nil)))
	w.AllowHTTP = true
	return w, logs
}

func testJob(t *testing.T, url string, secrets ...string) Job {
	t.Helper()
	if secrets == nil {
		secrets = []string{vectorSecret}
	}
	j := Job{
		Tenant: "acme", DeliveryID: NewID("dlv"), EndpointID: "ep_1", EventID: NewID("evt"),
		URL: url, Body: []byte(`{"data":{"card":"body-marker"}}`), Attempt: 3, Try: 1,
	}
	for i, plain := range secrets {
		id := "sec_" + string(rune('a'+i))
		sealed := seal(t, testSealer(t, testKey(1)), j.Tenant, j.EndpointID, id, plain)
		j.Sealed = append(j.Sealed, Secret{ID: id, Sealed: sealed})
	}
	return j
}

// deliver makes one attempt and returns its recorded result.
func deliver(t *testing.T, w *Worker, j Job) Result {
	t.Helper()
	q := w.q.(*fakeQueue)
	q.set(func() {
		if q.running == nil {
			q.running = map[string]int{}
		}
	})
	before := len(q.done())
	w.handle(context.Background(), j)
	all := q.done()
	if len(all) != before+1 {
		t.Fatalf("Finish was called %d times", len(all)-before)
	}
	return all[before].result
}

// expectedSignature is computed here, not with Sign, to check what is sent.
func expectedSignature(secret, id, timestamp string, body []byte) string {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, id+"."+timestamp+".")
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
