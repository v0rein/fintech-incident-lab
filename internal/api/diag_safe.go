//go:build !lab_unsafe

package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"time"
)

// v2: validate the host and resolve it in-process. Nothing is spawned, so
// there is no shell to inject into.
var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

const maxHostLen = 253

func validHost(h string) bool {
	if len(h) == 0 || len(h) > maxHostLen { // length first, before any parsing
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" // reject IPv6 zones like fe80::1%eth0
	}
	return hostRe.MatchString(h)
}

func diag(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host string `json:"host"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !validHost(in.Host) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid host"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, in.Host)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "lookup failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": in.Host, "addresses": addrs})
}
