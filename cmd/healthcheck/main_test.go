// ========================== Smoke test — cmd/healthcheck ===============================
//
//	Builds the standalone probe and runs it as a process. Probe logic is covered in
//	internal/sys/healthcheck; this test only proves the binary wires it up correctly:
//	the exit code matches the message the probe printed.
//
//	Like cmd/arxsentinel's smoke test, it does not assert exit 1 on a closed port:
//	the probe hardcodes localhost:9117, which a running arxsentinel may occupy.
//	Either verdict passes as long as it is self-consistent.
//
// =========================================================================================
package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealthcheckBinarySmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short mode")
	}

	// Same go build invocation as the cmd/arxsentinel smoke test, so both fail the
	// same way when the toolchain is missing.
	bin := filepath.Join(t.TempDir(), "healthcheck")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build healthcheck: %v\n%s", err, out)
	}

	// A timeout guards against a binary that hangs instead of probing and exiting.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	if ctx.Err() != nil {
		t.Fatalf("probe did not exit within 30s")
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v", bin, err)
		}
		code = exitErr.ExitCode()
	}

	switch code {
	case 0:
		if !strings.Contains(stdout.String(), "healthcheck: OK") {
			t.Errorf("exit 0 but stdout = %q, want success line", stdout.String())
		}
	case 1:
		if !strings.Contains(stderr.String(), "failed") {
			t.Errorf("exit 1 but stderr = %q, want failure message", stderr.String())
		}
	default:
		t.Errorf("exit code = %d, want 0 or 1", code)
	}
}
