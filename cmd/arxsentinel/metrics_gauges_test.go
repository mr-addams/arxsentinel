package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/parser"
	"github.com/mr-addams/arxsentinel/internal/core/state"
	"github.com/mr-addams/arxsentinel/internal/sys/config"
	"github.com/mr-addams/arxsentinel/internal/sys/utils"
)

func newTestTracker() *state.Tracker {
	return state.NewTracker(config.Config{
		State: config.StateConfig{MaxTrackedIPs: 1000},
	}, utils.Log)
}

func TestBuildUpdateGaugesCallbackReadsTrackerStatsNotEngineCounters(t *testing.T) {
	reg := newTrackerRegistry()

	tracker := newTestTracker()
	reg.set("nginx", "api", tracker)

	var capturedTracked, capturedSuspicious int
	cb := buildUpdateGaugesCallback(reg, func(s, p string, tracked, suspicious int) {
		capturedTracked = tracked
		capturedSuspicious = suspicious
	})

	// 1000 lines from 10 distinct IPs.
	ips := make([]string, 10)
	for i := 0; i < 10; i++ {
		ips[i] = fmt.Sprintf("10.0.0.%d", i+1)
	}
	for i := 0; i < 100; i++ {
		for _, ip := range ips {
			tracker.Update(&parser.LogEntry{
				Time:   time.Now(),
				RealIP: ip,
				Path:   "/",
				Status: 200,
			})
		}
	}

	// Engine's processed/events are line and threat-event counters — MUST NOT
	// be reflected in the tracked/suspicious gauges.
	cb("nginx", "api", 1_000_000 /*processed*/, 999_999 /*events*/)

	if got := capturedTracked; got != 10 {
		t.Fatalf("tracked = %d, want 10 (engine counters must NOT be reported)", got)
	}
	if got := capturedSuspicious; got != 0 {
		t.Fatalf("suspicious = %d, want 0", got)
	}
}

func TestBuildUpdateGaugesCallbackNoTrackerNoGauge(t *testing.T) {
	reg := newTrackerRegistry()
	calls := 0
	cb := buildUpdateGaugesCallback(reg, func(s, p string, tracked, suspicious int) { calls++ })
	cb("raw_forward", "p", 123, 456)
	if calls != 0 {
		t.Errorf("callback called %d times without registered tracker, want 0", calls)
	}
}
