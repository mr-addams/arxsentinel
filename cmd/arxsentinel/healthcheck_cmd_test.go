// ========================== Tests — healthcheck subcommand ============================
//
//	Unit: argv routing in isHealthcheckInvocation.
//	Smoke: the built binary runs the probe both as a subcommand and under the
//	"healthcheck" name, and exits with a code matching its own output.
//
//	WHY THE SMOKE TEST DOES NOT ASSERT EXIT 1 ON A CLOSED PORT:
//	  The subcommand hardcodes localhost:9117, and this suite cannot redirect it.
//	  On a developer machine or CI runner that port may be taken by a running
//	  arxsentinel, which makes the probe report healthy. The closed-port → 1 branch
//	  is covered deterministically with ephemeral ports in internal/sys/healthcheck.
//	  The smoke test instead accepts either verdict and checks that the output
//	  belongs to the verdict reported — that still proves the subcommand ran.
//
// =========================================================================================
package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsHealthcheckInvocation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{"explicit subcommand", []string{"arxsentinel", "healthcheck"}, true},
		{"subcommand with absolute path", []string{"/usr/local/bin/arxsentinel", "healthcheck"}, true},
		{"symlink name with absolute path", []string{"/healthcheck"}, true},
		{"symlink name bare", []string{"healthcheck"}, true},
		{"symlink name with extra args", []string{"/healthcheck", "--anything"}, true},
		{"plain daemon start", []string{"/arxsentinel"}, false},
		{"daemon with flags", []string{"arxsentinel", "--config", "/etc/x.yaml"}, false},
		{"empty argv", []string{}, false},
		{"nil argv", nil, false},
		// Must not match on any argument: "healthcheck" as a value of another
		// subcommand is not a request to run the probe.
		{"validate with healthcheck argument", []string{"arxsentinel", "validate", "healthcheck"}, false},
		{"cleanup subcommand", []string{"arxsentinel", "cleanup"}, false},
		{"binary named like probe but with suffix", []string{"/usr/bin/healthcheck-old"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isHealthcheckInvocation(tc.args); got != tc.want {
				t.Errorf("isHealthcheckInvocation(%q) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

// buildBinary compiles arxsentinel into a temporary directory. It mirrors the
// go build call used by distributed_ncs_integration_test.go so both tests fail
// the same way when the toolchain is missing.
func buildBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "arxsentinel")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build arxsentinel: %v\n%s", err, out)
	}
	return bin
}

// runProbeBinary executes bin with args and returns the exit code and stdout/stderr.
// A timeout guards against the daemon starting by mistake: the daemon never exits
// on its own, so a dispatch bug would otherwise hang the suite.
func runProbeBinary(t *testing.T, bin string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	if ctx.Err() != nil {
		t.Fatalf("process did not exit within 30s — dispatch likely fell through to the daemon")
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v", bin, err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

// assertProbeVerdict checks that the exit code agrees with the message the probe printed.
// Either verdict is acceptable here (see the file header); a mismatch is the bug.
func assertProbeVerdict(t *testing.T, code int, stdout, stderr string) {
	t.Helper()
	switch code {
	case 0:
		if !strings.Contains(stdout, "healthcheck: OK") {
			t.Errorf("exit 0 but stdout = %q, want success line", stdout)
		}
	case 1:
		if !strings.Contains(stderr, "failed") {
			t.Errorf("exit 1 but stderr = %q, want failure message", stderr)
		}
	default:
		t.Errorf("exit code = %d, want 0 or 1", code)
	}
}

func TestHealthcheckSubcommandSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short mode")
	}
	bin := buildBinary(t)

	code, stdout, stderr := runProbeBinary(t, bin, "healthcheck")
	assertProbeVerdict(t, code, stdout, stderr)
}

func TestHealthcheckSymlinkSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short mode")
	}
	bin := buildBinary(t)

	// The image ships /healthcheck as a symlink to /arxsentinel. Reproducing that
	// layout here proves the basename routing works for the path the container
	// actually uses, not only for the argv[0] that go test passes directly.
	link := filepath.Join(filepath.Dir(bin), "healthcheck")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	code, stdout, stderr := runProbeBinary(t, link)
	assertProbeVerdict(t, code, stdout, stderr)
}
