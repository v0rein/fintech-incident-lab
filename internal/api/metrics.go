package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// metricsPattern is the mux pattern of the scrape endpoint. Requests matching it are never counted, so scraping
// cannot move the SLO ratio.
const metricsPattern = "GET /metrics"

// 0.5 is the latency SLO threshold (500 ms) and must stay a bucket boundary: the p99 query and the dashboard read it.
var buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type reqKey struct{ route, code string }

type hist struct {
	counts []uint64 // per bucket (not cumulative), last slot = +Inf
	sum    float64
	n      uint64
}

// metrics is a hand-rolled Prometheus text-format exporter: three series, no client library to track
// (ponytail: add prometheus/client_golang if the series count grows beyond a handful).
// Every label value is a mux pattern, an HTTP status code or the constant "unmatched", never a raw path,
// so cardinality is bounded by the route table and nothing needs escaping.
type metrics struct {
	mu       sync.Mutex
	requests map[reqKey]uint64
	dur      map[string]*hist
	canceled map[string]uint64
}

func newMetrics() *metrics {
	return &metrics{requests: map[reqKey]uint64{}, dur: map[string]*hist{}, canceled: map[string]uint64{}}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// init pre-creates the series of one route at 0. A Prometheus counter that first appears with value 1 has no earlier
// sample, so rate() and increase() cannot see that first event: the first 5xx of a fresh pod would be invisible to the
// alert. 500 is what the handlers write for a store failure (and what a panic is counted as); 503 is /readyz.
func (m *metrics) init(route string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, code := range []string{"200", "500", "503"} {
		m.requests[reqKey{route, code}] += 0
	}
	if m.dur[route] == nil {
		m.dur[route] = &hist{counts: make([]uint64, len(buckets)+1)}
	}
	m.canceled[route] += 0
}

// middleware records every request except the scrape endpoint. r.Pattern is filled in by the mux while it routes,
// so it is read after next returns; "" (404/405 from the mux, scanners) becomes the single label "unmatched".
// A handler panic is recorded as a 500 and then re-raised: net/http answers a panic by dropping the connection, so
// without this no 5xx would ever be counted for it. http.ErrAbortHandler is the deliberate abort, not a fault.
func (m *metrics) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			rec := recover()
			if rec != nil && rec != http.ErrAbortHandler {
				sw.code = http.StatusInternalServerError
			}
			if rec == nil || rec != http.ErrAbortHandler {
				m.record(r, sw.code, time.Since(start).Seconds())
			}
			if rec != nil {
				panic(rec)
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

func (m *metrics) record(r *http.Request, code int, secs float64) {
	route := r.Pattern
	if route == metricsPattern {
		return
	}
	if route == "" {
		route = "unmatched"
	}
	if errors.Is(r.Context().Err(), context.Canceled) {
		// Client hung up. Whatever status the handler wrote, this is not an outage: its own series, not in the SLO.
		m.mu.Lock()
		m.canceled[route]++
		m.mu.Unlock()
		return
	}
	if code == 0 {
		code = http.StatusOK
	}
	m.observe(route, strconv.Itoa(code), secs)
}

func (m *metrics) observe(route, code string, secs float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[reqKey{route, code}]++
	h := m.dur[route]
	if h == nil {
		h = &hist{counts: make([]uint64, len(buckets)+1)}
		m.dur[route] = h
	}
	i := sort.SearchFloat64s(buckets, secs) // first bucket with le >= secs
	h.counts[i]++
	h.sum += secs
	h.n++
}

func (m *metrics) serve(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	var b strings.Builder
	b.WriteString("# HELP http_requests_total Completed requests by mux route pattern and status code.\n# TYPE http_requests_total counter\n")
	keys := make([]reqKey, 0, len(m.requests))
	for k := range m.requests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].route != keys[j].route {
			return keys[i].route < keys[j].route
		}
		return keys[i].code < keys[j].code
	})
	for _, k := range keys {
		fmt.Fprintf(&b, "http_requests_total{route=%q,code=%q} %d\n", k.route, k.code, m.requests[k])
	}

	b.WriteString("# HELP http_request_duration_seconds Request latency by mux route pattern.\n# TYPE http_request_duration_seconds histogram\n")
	routes := make([]string, 0, len(m.dur))
	for r := range m.dur {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, r := range routes {
		h := m.dur[r]
		var cum uint64
		for i, le := range buckets {
			cum += h.counts[i]
			fmt.Fprintf(&b, "http_request_duration_seconds_bucket{route=%q,le=%q} %d\n", r, strconv.FormatFloat(le, 'g', -1, 64), cum)
		}
		cum += h.counts[len(buckets)]
		fmt.Fprintf(&b, "http_request_duration_seconds_bucket{route=%q,le=\"+Inf\"} %d\n", r, cum)
		fmt.Fprintf(&b, "http_request_duration_seconds_sum{route=%q} %g\n", r, h.sum)
		fmt.Fprintf(&b, "http_request_duration_seconds_count{route=%q} %d\n", r, h.n)
	}

	b.WriteString("# HELP http_requests_canceled_total Requests whose client went away; excluded from the SLO series.\n# TYPE http_requests_canceled_total counter\n")
	croutes := make([]string, 0, len(m.canceled))
	for r := range m.canceled {
		croutes = append(croutes, r)
	}
	sort.Strings(croutes)
	for _, r := range croutes {
		fmt.Fprintf(&b, "http_requests_canceled_total{route=%q} %d\n", r, m.canceled[r])
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
