// ========================== Module sys/healthcheck ====================================
//
//	TCP + HTTP liveness probe for the ArxSentinel metrics endpoint.
//
//	WHAT IS HERE:
//	  - Run            — the probe: TCP dial, then GET /health with an exact body match
//	  - DefaultAddr    — the metrics address the probe targets
//	  - DefaultTimeout — per-stage budget for the probe
//
//	WHAT IS NOT HERE:
//	  - argv dispatch (cmd/arxsentinel/healthcheck_cmd.go)
//	  - the /health handler (cmd/arxsentinel/main.go)
//
//	WHY A SEPARATE PACKAGE:
//	  Two binaries call Run: `arxsentinel healthcheck` (Linux images) and the standalone
//	  cmd/healthcheck (FreeBSD image). Sharing one implementation keeps the two probes
//	  from drifting apart.
//
// =========================================================================================
package healthcheck

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// DefaultAddr is the metrics endpoint arxsentinel binds by default.
// Hardcoded on purpose: the probe runs inside the container without a config file,
// so it cannot read metrics.listen_addr. Changing the metrics port therefore makes
// this probe report unhealthy; the compose healthcheck must be overridden in that case.
const DefaultAddr = "localhost:9117"

// DefaultTimeout is the budget for each stage separately (TCP dial, then HTTP request).
// It stays below the Docker HEALTHCHECK --timeout=5s so the engine never kills the
// probe before it has reported its own verdict.
const DefaultTimeout = 3 * time.Second

// Run probes addr and returns the process exit code: 0 when healthy, 1 otherwise.
// Success goes to stdout and failure to stderr, so container logs keep the same
// shape as the former standalone binary.
func Run(addr string, timeout time.Duration, stdout, stderr io.Writer) int {
	// TCP dial first: a refused connection means the process crashed or is still
	// starting, and an HTTP request would only repeat the same failure more slowly.
	// The connection is closed at once because reachability is the only thing checked here.
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		fmt.Fprintf(stderr, "TCP dial to %s failed: %v\n", addr, err)
		return 1
	}
	_ = conn.Close()

	// Status code AND exact body: a reverse proxy can return 200 with a placeholder
	// page, and a 503 from a proxy must not pass as a healthy daemon.
	client := http.Client{Timeout: timeout}
	resp, err := client.Get("http://" + addr + "/health")
	if err != nil {
		fmt.Fprintf(stderr, "HTTP GET /health failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	// TrimSpace tolerates a trailing newline added by proxies or middleware;
	// the comparison itself stays strict so {"status":"ok "} is still rejected.
	payload := strings.TrimSpace(string(body))
	if resp.StatusCode != http.StatusOK || payload != `{"status":"ok"}` {
		fmt.Fprintf(stderr, "HTTP /health: status=%d body=%q\n", resp.StatusCode, payload)
		return 1
	}

	fmt.Fprintf(stdout, "healthcheck: OK (TCP %s + HTTP /health)\n", addr)
	return 0
}
