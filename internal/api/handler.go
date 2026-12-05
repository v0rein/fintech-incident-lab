// Package api is the HTTP surface of the transfer service.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"

	"github.com/v0rein/fintech-incident-lab/internal/store"
)

const maxBody = 1 << 20

func New(s store.Store) http.Handler {
	mux := http.NewServeMux()
	m := newMetrics()
	mux.HandleFunc(metricsPattern, m.serve)
	// route registers a handler and pre-creates its metric series at 0 (see metrics.init).
	route := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, h)
		m.init(pattern)
	}
	route("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// Liveness (/healthz) is process-only; readiness (/readyz) means "can reach the store".
	route("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Ping(r.Context()); err != nil {
			log.Printf("not ready: %v", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	route("POST /accounts", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Owner   string `json:"owner"`
			Opening int64  `json:"opening"`
		}
		if !decode(w, r, &in) {
			return
		}
		a, err := s.CreateAccount(r.Context(), in.Owner, in.Opening)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, a)
	})
	route("GET /accounts/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		b, err := s.Balance(r.Context(), id)
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "balance": b})
	})
	route("POST /transfers", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			From   string `json:"from"`
			To     string `json:"to"`
			Amount int64  `json:"amount"`
		}
		if !decode(w, r, &in) {
			return
		}
		if err := s.Transfer(r.Context(), in.From, in.To, in.Amount); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	route("POST /diag", diag) // implementation chosen by build tag
	return m.middleware(mux)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	// A second Decode must hit EOF: trailing data after the first value is rejected.
	if err := dec.Decode(v); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed request body"})
		return false
	}
	return true
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInvalid):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrInsufficient):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	default:
		log.Printf("internal error: %v", err) // detail stays in the log, not the response
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
