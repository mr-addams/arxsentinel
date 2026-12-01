// ========================== Tests — sys/healthcheck ====================================
//
//	Runs Run against real TCP listeners (httptest and ephemeral ports), never fixed
//	ports, so the suite does not collide with a running arxsentinel on 9117.
//
// =========================================================================================
package healthcheck

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newServer starts an httptest server and returns its host:port (without scheme),
// which is the form Run expects.
func newServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// fixedResponse returns a handler that always answers with the given status and body.
func fixedResponse(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}
}

// closedAddr returns an address that nothing listens on. The listener is closed
// before returning, so the port is free and the dial is refused.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	return addr
}

// probe runs Run and returns the exit code together with what it wrote to each stream.
func probe(addr string, timeout time.Duration) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(addr, timeout, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunHealthy(t *testing.T) {
	addr := newServer(t, fixedResponse(http.StatusOK, `{"status":"ok"}`))

	code, stdout, stderr := probe(addr, DefaultTimeout)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stdout, "healthcheck: OK") {
		t.Errorf("stdout = %q, want success line", stdout)
	}
}

func TestRunClosedPort(t *testing.T) {
	code, stdout, stderr := probe(closedAddr(t), DefaultTimeout)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "TCP dial to") {
		t.Errorf("stderr = %q, want TCP dial failure", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty on failure", stdout)
	}
}

func TestRunNon200Status(t *testing.T) {
	// Body is correct on purpose: only the status code differs, so the test
	// fails solely because of the 503.
	addr := newServer(t, fixedResponse(http.StatusServiceUnavailable, `{"status":"ok"}`))

	code, _, stderr := probe(addr, DefaultTimeout)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "status=503") {
		t.Errorf("stderr = %q, want status=503 in message", stderr)
	}
}

func TestRunWrongBody(t *testing.T) {
	cases := map[string]string{
		"different status value": `{"status":"degraded"}`,
		"extra text after JSON":  `{"status":"ok"} extra`,
		"empty body":             ``,
		"trailing space inside":  `{"status":"ok "}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			addr := newServer(t, fixedResponse(http.StatusOK, body))

			code, _, stderr := probe(addr, DefaultTimeout)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1 for body %q", code, body)
			}
			if !strings.Contains(stderr, "HTTP /health:") {
				t.Errorf("stderr = %q, want HTTP /health diagnostic", stderr)
			}
		})
	}
}

func TestRunBodyWhitespaceTolerated(t *testing.T) {
	// TrimSpace runs before the comparison, so surrounding whitespace from proxies
	// or middleware must not turn a healthy daemon into a failing probe.
	addr := newServer(t, fixedResponse(http.StatusOK, "\n  {\"status\":\"ok\"}\t\n"))

	code, _, stderr := probe(addr, DefaultTimeout)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr)
	}
}

func TestRunHungServerTimesOut(t *testing.T) {
	release := make(chan struct{})
	addr := newServer(t, func(_ http.ResponseWriter, _ *http.Request) {
		<-release
	})
	// Cleanups run LIFO: this one is registered after newServer's srv.Close, so it
	// runs first and unblocks the handler. Otherwise srv.Close would wait forever.
	t.Cleanup(func() { close(release) })

	start := time.Now()
	code, _, stderr := probe(addr, 200*time.Millisecond)
	elapsed := time.Since(start)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr, "HTTP GET /health failed") {
		t.Errorf("stderr = %q, want HTTP timeout message", stderr)
	}
	// The bound is generous on purpose: it only guards against a probe that hangs
	// indefinitely, not against scheduler jitter on a loaded CI machine.
	if elapsed > 5*time.Second {
		t.Errorf("probe took %v, timeout was not applied", elapsed)
	}
}

func TestRunWritesToCorrectStreams(t *testing.T) {
	t.Run("healthy writes only stdout", func(t *testing.T) {
		addr := newServer(t, fixedResponse(http.StatusOK, `{"status":"ok"}`))

		code, stdout, stderr := probe(addr, DefaultTimeout)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if stdout == "" {
			t.Error("stdout is empty, want success line")
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty on success", stderr)
		}
	})

	t.Run("failure writes only stderr", func(t *testing.T) {
		code, stdout, stderr := probe(closedAddr(t), DefaultTimeout)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if stderr == "" {
			t.Error("stderr is empty, want failure message")
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty on failure", stdout)
		}
	})
}
