// ========================== Healthcheck binary — FreeBSD image ==========================
//
//	Standalone probe that remains only because the FreeBSD container image still ships
//	it as /healthcheck. Linux images no longer build it: they run `arxsentinel healthcheck`
//	(cmd/arxsentinel/healthcheck_cmd.go), which avoids a second 5.9 MB binary there.
//	The probe logic lives in internal/sys/healthcheck; this file is only the entry point.
//
// =========================================================================================
package main

import (
	"os"

	"github.com/mr-addams/arxsentinel/internal/sys/healthcheck"
)

// main uses the same target and budget as the built-in subcommand, so the two
// probes can never report different verdicts for the same container.
func main() {
	os.Exit(healthcheck.Run(healthcheck.DefaultAddr, healthcheck.DefaultTimeout, os.Stdout, os.Stderr))
}
