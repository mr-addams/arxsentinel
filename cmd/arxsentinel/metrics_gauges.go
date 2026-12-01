package main

// buildUpdateGaugesCallback returns the runtime.MetricsCallbacks.UpdateGauges
// implementation used by the main metrics loop.
//
// WHY the engine's numbers are ignored:
// arx-core's runStats invokes UpdateGauges(stream, pipeline, processed, events)
// where `processed` is a LINE counter and `events` is a THREAT-event counter —
// NEITHER is an IP count. Feeding them straight into the tracked/suspicious
// gauges produced misleading time series. The source of truth is the
// state.Tracker that serves this (stream, pipeline): read TrackedIPs/Suspicious
// from it via GetStats and set the gauges from there.
//
// When no tracker is registered for the key (raw_forward pipelines never build
// one), the gauges are left untouched — a missing series is honest, a zero
// would claim the pipeline tracks nothing.
//
// `update` is injectable so tests can capture the values without touching
// the real metrics instance.
func buildUpdateGaugesCallback(
	reg *trackerRegistry,
	update func(stream, pipeline string, tracked, suspicious int),
) func(stream, pipeline string, _, _ int64) {
	return func(stream, pipeline string, _, _ int64) {
		tracker, ok := reg.get(stream, pipeline)
		if !ok {
			return
		}
		stats := tracker.GetStats()
		update(stream, pipeline, stats.TrackedIPs, stats.Suspicious)
	}
}
