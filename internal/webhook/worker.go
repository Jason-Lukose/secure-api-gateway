package webhook

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jason-Lukose/secure-api-gateway/internal/netguard"
)

const (
	maxRunning     = 64
	maxPerEndpoint = 4
	maxPerTenant   = 16

	attemptTimeout = 10 * time.Second // the whole attempt, from DNS to response headers
	claimLease     = time.Minute
	queueTimeout   = 5 * time.Second // for one Claim or Finish

	idlePoll = time.Second
	busyPoll = 100 * time.Millisecond
	maxPause = 30 * time.Second // longest wait while the queue is failing

	disableFailures = 20
	disableAfter    = 24 * time.Hour

	keepEvents = 30 * 24 * time.Hour
	purgeEvery = time.Hour
	purgeLimit = 5 * time.Minute

	maxResponseHeaderBytes = 16 << 10
	userAgent              = "secure-api-gateway-webhooks/1"
)

// retryWaits[n-1] is the wait after failed try n. There is none after try 8.
var retryWaits = [MaxTries - 1]time.Duration{
	5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute,
	time.Hour, 4 * time.Hour, 10 * time.Hour,
}

// Worker delivers queued events.
type Worker struct {
	// AllowHTTP permits http and any port, for local use. Set it before Run.
	AllowHTTP bool

	q       Queue
	sealer  *Sealer
	log     *slog.Logger
	rt      http.RoundTripper
	timeout time.Duration

	claimHealth, finishHealth, purgeHealth health
}

// NewWorker returns a worker that connects only through dial, which must be the
// guarded dialer of netguard.
func NewWorker(q Queue, s *Sealer, dial func(time.Duration) *net.Dialer, log *slog.Logger) *Worker {
	return &Worker{
		q: q, sealer: s, log: log, timeout: attemptTimeout,
		// Used directly, not through http.Client, so a redirect is just an answer.
		rt: &http.Transport{
			// A proxy would connect on our behalf and skip the address check.
			Proxy:       nil,
			DialContext: dial(attemptTimeout).DialContext,
			// One connection for each attempt: every attempt resolves the name and
			// passes the address check again, and no connection is shared or kept.
			DisableKeepAlives:      true,
			ForceAttemptHTTP2:      true,
			DisableCompression:     true,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    attemptTimeout,
			MaxResponseHeaderBytes: maxResponseHeaderBytes,
		},
	}
}

// Run delivers until ctx ends, and returns when the running attempts have
// finished and their results are recorded.
func (w *Worker) Run(ctx context.Context) {
	var background sync.WaitGroup
	background.Go(func() { w.purge(ctx) })
	defer background.Wait()

	done := make(chan struct{}, maxRunning)
	running := 0
	var pause time.Duration // above zero while Claim is failing
	timer := time.NewTimer(0)
	defer timer.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			continue
		case <-done:
			running--
			if pause > 0 {
				continue // do not hurry a failing queue
			}
		case <-timer.C:
		}
		free := maxRunning - running
		if free == 0 || ctx.Err() != nil {
			continue
		}
		jobs, err := w.claim(ctx, free)
		if err != nil {
			pause = min(max(2*pause, idlePoll), maxPause)
			w.claimHealth.failed(w.log, "claim", err)
			timer.Reset(pause)
			continue
		}
		pause = 0
		w.claimHealth.ok(w.log, "claim")
		for _, j := range jobs {
			running++
			// Not ctx: a claimed attempt runs to its end during shutdown.
			go func(ctx context.Context) {
				defer func() { done <- struct{}{} }()
				w.handle(ctx, j)
			}(context.WithoutCancel(ctx))
		}
		if len(jobs) > 0 {
			timer.Reset(busyPoll)
		} else {
			timer.Reset(idlePoll)
		}
	}
	for ; running > 0; running-- {
		<-done
	}
}

// claim is not cancelled by shutdown: a claim cut off half way could leave
// deliveries leased that nobody sends.
func (w *Worker) claim(ctx context.Context, free int) ([]Job, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), queueTimeout)
	defer cancel()
	return w.q.Claim(ctx, free, maxPerEndpoint, maxPerTenant, claimLease)
}

func (w *Worker) handle(ctx context.Context, j Job) {
	log := w.log.With("tenant", j.Tenant, "delivery", j.DeliveryID, "endpoint", j.EndpointID, "attempt", j.Attempt)
	// One bad delivery must not stop all the others.
	defer func() {
		if p := recover(); p != nil {
			logPanic(log, p)
		}
	}()

	start := time.Now()
	status, outcome, reason := w.attempt(ctx, log, j)
	r := Result{Outcome: outcome, StatusCode: status, Duration: time.Since(start)}
	switch {
	case status == http.StatusGone:
		r.Disable = DisabledGone
	case outcome != "":
		r.Retry = retryAfter(j.Try)
	}

	level := slog.LevelInfo
	if outcome == OutcomeInternal {
		level = slog.LevelError // the operator has to fix this one
	}
	attrs := []slog.Attr{
		slog.String("outcome", cmp.Or(string(outcome), "success")), slog.Int("status", status), slog.Duration("duration", r.Duration),
	}
	if reason != "" {
		attrs = append(attrs, slog.String("reason", reason))
	}
	log.LogAttrs(ctx, level, "delivery attempt", attrs...)

	ctx, cancel := context.WithTimeout(ctx, queueTimeout)
	defer cancel()
	// If this fails, the lease runs out and the delivery is sent again.
	if err := w.q.Finish(ctx, j, r, disableFailures, disableAfter); err != nil {
		w.finishHealth.failed(w.log, "finish", err)
		return
	}
	w.finishHealth.ok(w.log, "finish")
}

// attempt sends the event once. reason explains the outcome to the
// operator where the partner must not see it or cannot act on it; it is our own fixed text.
func (w *Worker) attempt(ctx context.Context, log *slog.Logger, j Job) (status int, outcome Outcome, reason string) {
	defer func() {
		if p := recover(); p != nil {
			logPanic(log, p)
			status, outcome, reason = 0, OutcomeInternal, "panic"
		}
	}()
	// Checked again here: the stored URL may predate the current settings.
	if CheckURL(j.URL, w.AllowHTTP) != nil {
		return 0, OutcomeBlocked, ""
	}
	at := time.Now()
	signatures, err := w.sign(j, at)
	if err != nil {
		return 0, OutcomeInternal, err.Error()
	}

	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.URL, bytes.NewReader(j.Body))
	if err != nil {
		return 0, OutcomeInternal, "cannot build the request" // err would hold the URL
	}
	req.Header.Set(HeaderID, j.EventID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(at.Unix(), 10))
	req.Header.Set(HeaderSignature, signatures)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	// Also stops the transport draining the response body on Close.
	req.Close = true

	resp, err := w.rt.RoundTrip(req)
	if err != nil {
		outcome := outcomeOf(err)
		if outcome == OutcomeBlocked && !addressURL(j.URL) {
			// Partners must not learn which names exist inside our network, so this
			// looks like a name that does not resolve. Our log has the reason.
			return 0, OutcomeConnection, "the name leads to a blocked address"
		}
		return 0, outcome, ""
	}
	// Never read: the status is all we need, and the body could be endless.
	_ = resp.Body.Close()
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		return code, "", ""
	case code >= 300 && code < 400:
		return code, OutcomeRedirect, ""
	default:
		return code, OutcomeStatus, ""
	}
}

// sign signs with every active secret, so a partner can change over at any time
// during a rotation (S-19). Nothing is sent unless all of them work.
func (w *Worker) sign(j Job, at time.Time) (string, error) {
	if len(j.Sealed) == 0 {
		return "", errors.New("the endpoint has no active secret")
	}
	signatures := make([]string, 0, len(j.Sealed))
	for _, s := range j.Sealed {
		plain, err := w.sealer.Open(j.Tenant, j.EndpointID, s.ID, s.Sealed)
		if err != nil {
			return "", fmt.Errorf("secret %s: %w", s.ID, err)
		}
		signature, err := Sign(plain, j.EventID, at, j.Body)
		if err != nil {
			return "", fmt.Errorf("secret %s: %w", s.ID, err)
		}
		signatures = append(signatures, signature)
	}
	return strings.Join(signatures, " "), nil
}

// addressURL reports whether the URL names an IP address, not a host name.
func addressURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(u.Hostname())
	return err == nil
}

// outcomeOf turns a transport error into a fixed code. The error text, which may
// hold an address or words from the receiver, goes no further.
func outcomeOf(err error) Outcome {
	var netErr net.Error
	switch {
	case errors.Is(err, netguard.ErrBlocked):
		return OutcomeBlocked
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return OutcomeTimeout
	default:
		return OutcomeConnection
	}
}

// retryAfter is the wait after failed try number try, spread by up to 20% so
// that failures do not all come back at once. Zero means no more tries.
func retryAfter(try int) time.Duration {
	if try < 1 || try > len(retryWaits) {
		return 0
	}
	spread := 0.8 + 0.4*rand.Float64() //nolint:gosec // timing, not a secret
	return time.Duration(spread * float64(retryWaits[try-1]))
}

// purge deletes old events now and then, apart from the delivery loop.
func (w *Worker) purge(ctx context.Context) {
	ticker := time.NewTicker(purgeEvery)
	defer ticker.Stop()
	for {
		w.purgeOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *Worker) purgeOnce(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			logPanic(w.log, p)
		}
	}()
	limited, cancel := context.WithTimeout(ctx, purgeLimit)
	defer cancel()
	switch err := w.q.Purge(limited, keepEvents); {
	case ctx.Err() != nil: // shutting down
	case err != nil:
		w.purgeHealth.failed(w.log, "purge", err)
	default:
		w.purgeHealth.ok(w.log, "purge")
	}
}

// logPanic leaves out the panic's value, which could hold event data.
func logPanic(log *slog.Logger, p any) {
	log.Error("panic in the webhook worker", "type", fmt.Sprintf("%T", p), "stack", string(debug.Stack()))
}

// health logs when a queue operation starts and stops failing, not every time.
type health struct {
	mu   sync.Mutex
	down bool
}

func (h *health) failed(log *slog.Logger, operation string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.down {
		log.Error("webhook queue is failing", "operation", operation, "error", err.Error())
	}
	h.down = true
}

func (h *health) ok(log *slog.Logger, operation string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.down {
		log.Info("webhook queue works again", "operation", operation)
	}
	h.down = false
}
