package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/v0rein/fintech-incident-lab/internal/store"
)

type env struct {
	t *testing.T
	h http.Handler
}

func (e env) do(method, path, body string) (int, map[string]any) {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e env) account(owner string, opening int) string {
	e.t.Helper()
	code, out := e.do("POST", "/accounts", `{"owner":"`+owner+`","opening":`+itoa(opening)+`}`)
	if code != 200 {
		e.t.Fatalf("create account: %d %v", code, out)
	}
	return out["id"].(string)
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestHandlers_StatusCodes(t *testing.T) {
	e := env{t, New(store.NewMemory())}
	a, b := e.account("a", 100), e.account("b", 0)

	cases := []struct {
		name         string
		method, path string
		body         string
		want         int
	}{
		{"healthz", "GET", "/healthz", "", 200},
		{"transfer ok", "POST", "/transfers", `{"from":"` + a + `","to":"` + b + `","amount":40}`, 200},
		{"balance ok", "GET", "/accounts/" + a, "", 200},
		{"zero amount", "POST", "/transfers", `{"from":"` + a + `","to":"` + b + `","amount":0}`, 422},
		{"negative amount", "POST", "/transfers", `{"from":"` + a + `","to":"` + b + `","amount":-1}`, 422},
		{"same account", "POST", "/transfers", `{"from":"` + a + `","to":"` + a + `","amount":1}`, 422},
		{"overdraft", "POST", "/transfers", `{"from":"` + a + `","to":"` + b + `","amount":61}`, 409},
		{"unknown account transfer", "POST", "/transfers", `{"from":"nope","to":"` + b + `","amount":1}`, 404},
		{"unknown account balance", "GET", "/accounts/nope", "", 404},
		{"negative opening", "POST", "/accounts", `{"owner":"x","opening":-1}`, 422},
		{"malformed json", "POST", "/transfers", `{`, 400},
		{"unknown field", "POST", "/transfers", `{"from":"a","to":"b","amount":1,"extra":1}`, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if code, out := e.do(c.method, c.path, c.body); code != c.want {
				t.Fatalf("%s %s = %d %v, want %d", c.method, c.path, code, out, c.want)
			}
		})
	}

	_, out := e.do("GET", "/accounts/"+a, "")
	if out["balance"] != float64(60) {
		t.Fatalf("balance after one 40 transfer = %v, want 60", out["balance"])
	}
}

func TestDiagSafe_Rejects_Shell_Metacharacters(t *testing.T) {
	e := env{t, New(store.NewMemory())}
	for _, host := range []string{"a;b", "a b", "$(id)", "a|b", "`id`", "a&&b", "-x", "", "fe80::1%eth0", "::1%x", strings.Repeat("a", 254), strings.Repeat("a.", 130) + "a"} {
		body, _ := json.Marshal(map[string]string{"host": host})
		if code, _ := e.do("POST", "/diag", string(body)); code != 400 {
			t.Errorf("host %q = %d, want 400", host, code)
		}
	}
	if code, out := e.do("POST", "/diag", `{"host":"localhost"}`); code != 200 {
		t.Fatalf("localhost = %d %v, want 200", code, out)
	}
}

// Edge cases at the JSON boundary all give 400, never a silent wrap or a 500.
func TestDecode_Rejects_Edge_Cases(t *testing.T) {
	e := env{t, New(store.NewMemory())}
	for name, body := range map[string]string{
		"int64 overflow":  `{"from":"a","to":"b","amount":9223372036854775808}`,
		"fractional":      `{"from":"a","to":"b","amount":5.5}`,
		"string amount":   `{"from":"a","to":"b","amount":"10"}`,
		"trailing object": `{"from":"a","to":"b","amount":1}{"x":1}`,
		"trailing junk":   `{"from":"a","to":"b","amount":1} garbage`,
		"empty body":      ``,
	} {
		if code, out := e.do("POST", "/transfers", body); code != 400 {
			t.Errorf("%s = %d %v, want 400", name, code, out)
		}
	}
	// Trailing whitespace is not trailing data.
	a, b := e.account("a", 5), e.account("b", 0)
	if code, _ := e.do("POST", "/transfers", `{"from":"`+a+`","to":"`+b+`","amount":1}`+"\n  "); code != 200 {
		t.Errorf("trailing whitespace = %d, want 200", code)
	}
}

func TestNulByteIs422_NotInternalError(t *testing.T) {
	e := env{t, New(store.NewMemory())}
	if code, _ := e.do("POST", "/accounts", `{"owner":"a\u0000b","opening":1}`); code != 422 {
		t.Errorf("NUL owner = %d, want 422", code)
	}
	if code, _ := e.do("GET", "/accounts/a%00b", ""); code != 422 {
		t.Errorf("NUL id = %d, want 422", code)
	}
}

// failing returns the same error from every store method.
type failing struct{ err error }

func (f failing) CreateAccount(context.Context, string, int64) (store.Account, error) {
	return store.Account{}, f.err
}
func (f failing) Transfer(context.Context, string, string, int64) error { return f.err }
func (f failing) Balance(context.Context, string) (int64, error)        { return 0, f.err }
func (f failing) Ping(context.Context) error                            { return f.err }

func TestErrorMapping_Unknown_Errors_Are_500_Without_Detail(t *testing.T) {
	secret := "pq: password authentication failed for user lab"
	for name, err := range map[string]error{
		"plain":    errors.New(secret),
		"deadline": fmt.Errorf("%s: %w", secret, context.DeadlineExceeded),
	} {
		e := env{t, New(failing{err})}
		for _, c := range []struct{ method, path, body string }{
			{"POST", "/accounts", `{"owner":"a","opening":1}`},
			{"POST", "/transfers", `{"from":"a","to":"b","amount":1}`},
			{"GET", "/accounts/a", ""},
		} {
			code, out := e.do(c.method, c.path, c.body)
			if code != 500 || out["error"] != "internal error" {
				t.Errorf("%s %s %s = %d %v, want 500 generic", name, c.method, c.path, code, out)
			}
		}
	}
}

func TestErrorMapping_Wrapped_Sentinels_Keep_Their_Status(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{fmt.Errorf("wrap: %w", store.ErrNotFound), 404},
		{fmt.Errorf("wrap: %w", store.ErrInsufficient), 409},
		{fmt.Errorf("wrap: %w", store.ErrInvalid), 422},
	} {
		e := env{t, New(failing{c.err})}
		if code, _ := e.do("GET", "/accounts/a", ""); code != c.want {
			t.Errorf("%v = %d, want %d", c.err, code, c.want)
		}
	}
}

func TestReadyz_Reflects_Store_Reachability(t *testing.T) {
	if code, _ := (env{t, New(store.NewMemory())}).do("GET", "/readyz", ""); code != 200 {
		t.Errorf("healthy store /readyz = %d, want 200", code)
	}
	e := env{t, New(failing{errors.New("db down")})}
	if code, out := e.do("GET", "/readyz", ""); code != 503 || strings.Contains(fmt.Sprint(out), "db down") {
		t.Errorf("broken store /readyz = %d %v, want 503 without detail", code, out)
	}
	// Liveness stays process-only: a dead DB must not restart the pod.
	if code, _ := e.do("GET", "/healthz", ""); code != 200 {
		t.Errorf("/healthz with broken store = %d, want 200", code)
	}
}
