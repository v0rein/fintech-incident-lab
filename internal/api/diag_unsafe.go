//go:build lab_unsafe

// DELIBERATE LAB WEAKNESS, DO NOT COPY. This file exists only in the v1 image
// (built with -tags lab_unsafe). It is the stage 1 foothold of the incident
// lab: user input is concatenated into a shell command line (OS command
// injection, CWE-78). The default build (v2) uses diag_safe.go instead and
// contains none of this.

package api

import (
	"net/http"
	"os/exec"
	"time"
)

func diag(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host string `json:"host"`
	}
	if !decode(w, r, &in) {
		return
	}
	// VULNERABLE ON PURPOSE: in.Host is not validated and reaches `sh -c`.
	cmd := exec.CommandContext(r.Context(), "sh", "-c", "getent hosts "+in.Host)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := http.StatusOK
	if err != nil {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, map[string]string{"output": string(out)})
}
