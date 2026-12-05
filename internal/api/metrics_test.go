package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/v0rein/fintech-incident-lab/internal/store"
)

// scrape returns the /metrics body.
func scrape(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /metrics = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("/metrics Content-Type = %q, want text/plain exposition format", ct)
	}
	return rec.Body.String()
}

// nonzero returns the lines of body that start with prefix and have a value other than 0.
func nonzero(body, prefix string) []string {
	var out []string
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, prefix) && !strings.HasSuffix(l, " 0") {
			out = append(out, l)
		}
	}
	return out
}

func want(t *testing.T, body, line string) {
	t.Helper()
	if !strings.Contains(body, line+"\n") {
		t.Errorf("metrics missing line %q in:\n%s", line, body)
	}
}

func TestMetrics_CountsByRouteAndCode(t *testing.T) {
	h := New(store.NewMemory())
	e := env{t, h}
	a, b := e.account("a", 100), e.account("b", 0)
	e.do("GET", "/healthz", "")
	e.do("GET", "/healthz", "")
	e.do("POST", "/transfers", `{"from":"`+a+`","to":"`+b+`","amount":10}`)
	e.do("GET", "/accounts/nope", "")

	body := scrape(t, h)
	want(t, body, `http_requests_total{route="GET /healthz",code="200"} 2`)
	want(t, body, `http_requests_total{route="POST /accounts",code="200"} 2`)
	want(t, body, `http_requests_total{route="POST /transfers",code="200"} 1`)
	want(t, body, `http_requests_total{route="GET /accounts/{id}",code="404"} 1`)
	// Histogram: count and the +Inf bucket agree, and the 500 ms SLO boundary exists as a bucket.
	want(t, body, `http_request_duration_seconds_count{route="GET /healthz"} 2`)
	want(t, body, `http_request_duration_seconds_bucket{route="GET /healthz",le="+Inf"} 2`)
	if !strings.Contains(body, `http_request_duration_seconds_bucket{route="POST /transfers",le="0.5"}`) {
		t.Errorf("no le=\"0.5\" bucket (the 500 ms latency SLO threshold):\n%s", body)
	}
}

// The route label is the mux pattern, so path parameters and scanner garbage cannot explode cardinality.
func TestMetrics_RouteLabelIsPatternNotRawPath(t *testing.T) {
	h := New(store.NewMemory())
	e := env{t, h}
	for _, p := range []string{"/accounts/aaa-111", "/accounts/bbb-222", "/accounts/ccc-333", "/wp-admin/x1", "/wp-admin/x2"} {
		e.do("GET", p, "")
	}
	body := scrape(t, h)
	want(t, body, `http_requests_total{route="GET /accounts/{id}",code="404"} 3`)
	want(t, body, `http_requests_total{route="unmatched",code="404"} 2`)
	for _, leak := range []string{"aaa-111", "bbb-222", "ccc-333", "wp-admin"} {
		if strings.Contains(body, leak) {
			t.Errorf("raw path fragment %q leaked into metric labels:\n%s", leak, body)
		}
	}
}

// 409 and 422 are business outcomes and 400 is a client error: all counted with their own code, none is 5xx.
func TestMetrics_BusinessOutcomesAreNotErrors(t *testing.T) {
	h := New(store.NewMemory())
	e := env{t, h}
	a, b := e.account("a", 10), e.account("b", 0)
	e.do("POST", "/transfers", `{"from":"`+a+`","to":"`+b+`","amount":99}`) // 409
	e.do("POST", "/transfers", `{"from":"`+a+`","to":"`+b+`","amount":0}`)  // 422
	e.do("POST", "/transfers", `{`)                                         // 400
	body := scrape(t, h)
	want(t, body, `http_requests_total{route="POST /transfers",code="409"} 1`)
	want(t, body, `http_requests_total{route="POST /transfers",code="422"} 1`)
	want(t, body, `http_requests_total{route="POST /transfers",code="400"} 1`)
	if regexp.MustCompile(`http_requests_total\{[^}]*code="5\d\d"\} [1-9]`).MatchString(body) {
		t.Errorf("a 5xx series is non-zero after only 409/422/400:\n%s", body)
	}
}

// A real store failure is a 5xx and is counted as such.
func TestMetrics_StoreFailureIsCountedAs5xx(t *testing.T) {
	h := New(failing{errors.New("db down")})
	env{t, h}.do("GET", "/accounts/a", "")
	want(t, scrape(t, h), `http_requests_total{route="GET /accounts/{id}",code="500"} 1`)
}

// A client that hung up (context.Canceled) is not an outage: it must not reach the SLO series, even though the
// handler writes a 500 for the failed store call.
func TestMetrics_CanceledContextIsExcludedFromSLO(t *testing.T) {
	h := New(failing{fmt.Errorf("query: %w", context.Canceled)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, "GET", "/accounts/a", nil))
	if rec.Code != 500 {
		t.Fatalf("precondition: handler wrote %d, want 500 (the case that would wrongly burn budget)", rec.Code)
	}
	body := scrape(t, h)
	if n := append(nonzero(body, "http_requests_total{"), nonzero(body, "http_request_duration_seconds_count{")...); len(n) > 0 {
		t.Errorf("canceled request leaked into the SLO series: %v", n)
	}
	want(t, body, `http_requests_canceled_total{route="GET /accounts/{id}"} 1`)
}

// Scraping must not move the SLO ratio (and a scrape storm must not look like traffic).
func TestMetrics_MetricsEndpointIsNotInSLOSeries(t *testing.T) {
	h := New(store.NewMemory())
	scrape(t, h)
	scrape(t, h)
	body := scrape(t, h)
	if strings.Contains(body, "/metrics") {
		t.Errorf("/metrics appears in its own series:\n%s", body)
	}
	if n := nonzero(body, "http_requests_total{"); len(n) > 0 {
		t.Errorf("scrapes alone moved http_requests_total: %v", n)
	}
}

// A counter that does not exist yet cannot show an increase: rate() needs two samples, so the FIRST 5xx of a
// fresh pod would be invisible. The known route x code series therefore exist at 0 from the first scrape.
func TestMetrics_KnownSeriesArePreInitialisedAtZero(t *testing.T) {
	body := scrape(t, New(store.NewMemory()))
	for _, line := range []string{
		`http_requests_total{route="POST /transfers",code="500"} 0`,
		`http_requests_total{route="POST /transfers",code="200"} 0`,
		`http_requests_total{route="GET /accounts/{id}",code="500"} 0`,
		`http_requests_total{route="GET /readyz",code="503"} 0`,
		`http_requests_canceled_total{route="POST /transfers"} 0`,
		`http_requests_canceled_total{route="GET /readyz"} 0`,
		`http_request_duration_seconds_count{route="POST /transfers"} 0`,
	} {
		want(t, body, line)
	}
	if strings.Contains(body, "/metrics") {
		t.Errorf("/metrics was pre-initialised, it must never appear:\n%s", body)
	}
}

// panicky panics inside the handler (readiness calls Ping).
type panicky struct{ failing }

func (panicky) Ping(context.Context) error { panic("boom") }

// net/http recovers a handler panic by dropping the connection, so no status is ever written. The middleware
// must still count it as a 500 (it is a server failure) and then let the panic continue.
func TestMetrics_HandlerPanicIsCountedAs500AndRepanics(t *testing.T) {
	h := New(panicky{failing{errors.New("x")}})
	var got any
	func() {
		defer func() { got = recover() }()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/readyz", nil))
	}()
	if got != "boom" {
		t.Fatalf("panic value = %v, want it re-raised unchanged", got)
	}
	want(t, scrape(t, h), `http_requests_total{route="GET /readyz",code="500"} 1`)
}

type aborting struct{ failing }

func (aborting) Ping(context.Context) error { panic(http.ErrAbortHandler) }

// http.ErrAbortHandler is the deliberate "abort this response" panic, not a server fault: re-raised, not counted.
func TestMetrics_AbortHandlerPanicIsNotCounted(t *testing.T) {
	h := New(aborting{failing{errors.New("x")}})
	var got any
	func() {
		defer func() { got = recover() }()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/readyz", nil))
	}()
	if got != http.ErrAbortHandler {
		t.Fatalf("panic value = %v, want http.ErrAbortHandler re-raised", got)
	}
	if strings.Contains(scrape(t, h), `code="500"} 1`) {
		t.Errorf("ErrAbortHandler was counted as a 500")
	}
}
