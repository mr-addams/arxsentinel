// ========================== healthcheck subcommand ====================================
//
//	Container HEALTHCHECK entry point served by the main binary.
//	Probe logic: internal/sys/healthcheck.
//
//	Two ways in:
//	  arxsentinel healthcheck   — explicit subcommand (Dockerfile HEALTHCHECK)
//	  /healthcheck              — symlink to /arxsentinel in the image; the name alone selects the probe
//
// =========================================================================================
package main

import (
	"os"
	"path/filepath"

	"github.com/mr-addams/arxsentinel/internal/sys/healthcheck"
)

// isHealthcheckInvocation reports whether argv asks for the probe instead of the daemon.
// The basename check exists because existing docker-compose files call `/healthcheck`:
// earlier images shipped it as a separate binary. The image keeps that path alive as a
// symlink to the main binary, so those files keep working without edits.
// filepath.Base is used so both "/healthcheck" and "healthcheck" match.
func isHealthcheckInvocation(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if filepath.Base(args[0]) == "healthcheck" {
		return true
	}
	return len(args) > 1 && args[1] == "healthcheck"
}

// runHealthcheckSubcommand probes the metrics endpoint and exits with the result.
// It must run before flag.Parse and config loading: the probe fires every 30s, and a
// broken config must not turn the container health check into a different failure.
func runHealthcheckSubcommand() {
	os.Exit(healthcheck.Run(healthcheck.DefaultAddr, healthcheck.DefaultTimeout, os.Stdout, os.Stderr))
}
