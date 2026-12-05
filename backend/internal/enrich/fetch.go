package enrich

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

// ErrNotFound is a definite "the source has no such subject" (HTTP 404).
var ErrNotFound = errors.New("not found at source")

// errUnavailable marks a source that keeps failing within one run; every
// further request is answered "not evaluated" without touching the network.
var errUnavailable = errors.New("source marked unavailable for this run")

// fetcher is the HTTP plumbing every source shares: a token bucket, bounded
// retries for transport errors, 429 and 5xx (honouring Retry-After), a
// response size cap and a breaker that stops hammering a source that is
// down. One fetcher per source.
type fetcher struct {
	name      string
	client    *http.Client
	limiter   *ratelimit.TokenBucket
	maxBytes  int64
	retries   int
	backoff   time.Duration
	userAgent string
	sleep     func(context.Context, time.Duration) error

	mu          sync.Mutex
	consecutive int // failures in a row after retries
	tripAfter   int
	requests    int
	failures    int
}

func newFetcher(name string, ratePerSec float64, burst int) *fetcher {
	return &fetcher{
		name:      name,
		client:    &http.Client{Timeout: 30 * time.Second},
		limiter:   ratelimit.NewTokenBucket(ratePerSec, burst),
		maxBytes:  16 << 20,
		retries:   3,
		backoff:   time.Second,
		userAgent: "bomhort-enrichment (+https://github.com/seebom-labs/BOMHort)",
		sleep:     sleepCtx,
		tripAfter: 5,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// stats returns how many requests were sent and how many ended in failure.
func (f *fetcher) stats() (requests, failures int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests, f.failures
}

func (f *fetcher) tripped() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tripAfter > 0 && f.consecutive >= f.tripAfter
}

func (f *fetcher) record(ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if ok {
		f.consecutive = 0
		return
	}
	f.failures++
	f.consecutive++
}

// get fetches url and returns the body. A 404 is ErrNotFound (definite);
// every other failure is a plain error and must become "not evaluated".
func (f *fetcher) get(ctx context.Context, url string) ([]byte, error) {
	if f.tripped() {
		return nil, errUnavailable
	}
	var lastErr error
	for attempt := 0; attempt <= f.retries; attempt++ {
		if attempt > 0 {
			wait := f.backoff << (attempt - 1)
			if ra, ok := lastErr.(retryAfterError); ok && ra.after > wait {
				wait = ra.after
			}
			if wait > time.Minute {
				wait = time.Minute
			}
			if err := f.sleep(ctx, wait); err != nil {
				return nil, err
			}
		}
		if err := f.limiter.Wait(ctx); err != nil {
			return nil, err
		}
		body, err := f.once(ctx, url)
		if err == nil || errors.Is(err, ErrNotFound) {
			f.record(true)
			return body, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
		if !retryable(err) {
			break
		}
	}
	f.record(false)
	return nil, lastErr
}

type statusError struct{ code int }

func (e statusError) Error() string { return "HTTP " + strconv.Itoa(e.code) }

type retryAfterError struct {
	statusError
	after time.Duration
}

func retryable(err error) bool {
	var se statusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	var ra retryAfterError
	if errors.As(err, &ra) {
		return true
	}
	return true // transport error, timeout, short read
}

func (f *fetcher) once(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", f.userAgent)
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return nil, retryAfterError{statusError{resp.StatusCode}, time.Duration(secs) * time.Second}
	case resp.StatusCode != http.StatusOK:
		return nil, statusError{resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > f.maxBytes {
		return nil, fmt.Errorf("%s response larger than %d bytes", f.name, f.maxBytes)
	}
	return body, nil
}
