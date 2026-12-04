package api

import (
	"bytes"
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
	for _, host := range []string{"a;b", "a b", "$(id)", "a|b", "`id`", "a&&b", "-x", ""} {
		body, _ := json.Marshal(map[string]string{"host": host})
		if code, _ := e.do("POST", "/diag", string(body)); code != 400 {
			t.Errorf("host %q = %d, want 400", host, code)
		}
	}
	if code, out := e.do("POST", "/diag", `{"host":"localhost"}`); code != 200 {
		t.Fatalf("localhost = %d %v, want 200", code, out)
	}
}
