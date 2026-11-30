package main

import (
	"sync"

	"github.com/mr-addams/arxsentinel/internal/core/state"
)

// trackerKey identifies a single (stream, pipeline) pair.
//
// TrackerGroup may share one *state.Tracker between several pipelines
// of one stream; the gauge callback is keyed by (stream, pipeline) — not by
// group — so every pipeline reports the tracker that actually serves it.
type trackerKey struct {
	stream   string
	pipeline string
}

// trackerRegistry maps (stream, pipeline) → *state.Tracker.
//
// Concurrency-safe: securityFactory.Build/Reload write on the pipeline (re)build
// path (SIGHUP-rebuild overwrites or removes, so a stale tracker can never be
// reported), and the metrics callback reads on the periodic stats tick.
type trackerRegistry struct {
	mu sync.RWMutex
	m  map[trackerKey]*state.Tracker
}

// newTrackerRegistry creates an empty registry.
func newTrackerRegistry() *trackerRegistry {
	return &trackerRegistry{m: make(map[trackerKey]*state.Tracker)}
}

// set registers (or overwrites) the tracker for a (stream, pipeline) key.
//
// Called from: securityFactory.Build and securityFactory.Reload.
func (r *trackerRegistry) set(stream, pipeline string, t *state.Tracker) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[trackerKey{stream: stream, pipeline: pipeline}] = t
}

// remove drops the entry for a (stream, pipeline) key.
//
// Needed because a SIGHUP can flip a pipeline into raw_forward mode: that
// pipeline no longer updates a tracker, so its previous entry must disappear
// rather than keep reporting frozen counts.
//
// Called from: securityFactory.Build and securityFactory.Reload.
func (r *trackerRegistry) remove(stream, pipeline string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, trackerKey{stream: stream, pipeline: pipeline})
}

// get returns the tracker serving a (stream, pipeline) key.
//
// Called from: metrics callback (buildUpdateGaugesCallback) on the stats tick.
// Returns ok=false when no tracker is registered for the key — e.g. a
// raw_forward pipeline, which never feeds a tracker.
func (r *trackerRegistry) get(stream, pipeline string) (*state.Tracker, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.m[trackerKey{stream: stream, pipeline: pipeline}]
	return t, ok
}
