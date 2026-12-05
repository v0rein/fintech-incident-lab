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
	if regexp.MustCompile(`http_requests_total\{[^}]*code="5\d\d"`).MatchString(body) {
		t.Errorf("a 5xx series exists after only 409/422/400:\n%s", body)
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
	if strings.Contains(body, "http_requests_total{") || strings.Contains(body, "http_request_duration_seconds_count{") {
		t.Errorf("canceled request leaked into the SLO series:\n%s", body)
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
	if strings.Contains(body, "http_requests_total{") {
		t.Errorf("scrapes alone produced http_requests_total series:\n%s", body)
	}
}
