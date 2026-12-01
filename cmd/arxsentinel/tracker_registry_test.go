package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mr-addams/arxsentinel/internal/core/state"
	"github.com/mr-addams/arxsentinel/internal/core/whitelist"
	"github.com/mr-addams/arxsentinel/internal/sys/config"
	"github.com/mr-addams/arxsentinel/internal/sys/utils"
)

func TestTrackerRegistryMissWithoutEntry(t *testing.T) {
	reg := newTrackerRegistry()
	if _, ok := reg.get("nginx", "api"); ok {
		t.Error("miss on empty registry returned ok=true")
	}
}

func TestTrackerRegistryHitAndOverwrite(t *testing.T) {
	reg := newTrackerRegistry()
	t1 := state.NewTracker(config.Config{
		State: config.StateConfig{MaxTrackedIPs: 1000},
	}, utils.Log)
	reg.set("nginx", "api", t1)

	got, ok := reg.get("nginx", "api")
	if !ok {
		t.Fatal("hit on registered tracker returned ok=false")
	}
	if got != t1 {
		t.Error("hit returned different tracker than set")
	}

	// Overwrite must replace — not accumulate.
	t2 := state.NewTracker(config.Config{
		State: config.StateConfig{MaxTrackedIPs: 1000},
	}, utils.Log)
	reg.set("nginx", "api", t2)
	got, ok = reg.get("nginx", "api")
	if !ok || got != t2 {
		t.Error("overwrite did not replace tracker under the same key")
	}

	// A different (stream, pipeline) pair is an independent key.
	if _, ok := reg.get("nginx", "admin"); ok {
		t.Error("different pipeline reported a registered tracker")
	}
}

func TestTrackerRegistryRemove(t *testing.T) {
	reg := newTrackerRegistry()
	tr := state.NewTracker(config.Config{
		State: config.StateConfig{MaxTrackedIPs: 1000},
	}, utils.Log)
	reg.set("nginx", "api", tr)
	reg.remove("nginx", "api")
	if _, ok := reg.get("nginx", "api"); ok {
		t.Error("removed key still reported by get")
	}
	// Removing an absent key must be a no-op, not a panic.
	reg.remove("nginx", "never-registered")
}

func TestTrackerRegistryConcurrentReadersAndWriters(t *testing.T) {
	reg := newTrackerRegistry()
	var wg sync.WaitGroup
	const n = 8
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			stream := fmt.Sprintf("stream-%d", i)
			tr := state.NewTracker(config.Config{
				State: config.StateConfig{MaxTrackedIPs: 100},
			}, utils.Log)
			// Repeated overwrite/remove under the same key mirrors SIGHUP
			// re-registration racing with the stats tick.
			for j := 0; j < 50; j++ {
				reg.set(stream, "p", tr)
				reg.remove(stream, "p")
			}
			reg.set(stream, "p", tr)
		}(i)
		go func(i int) {
			defer wg.Done()
			stream := fmt.Sprintf("stream-%d", i)
			for j := 0; j < 50; j++ {
				reg.get(stream, "p")
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		if _, ok := reg.get(fmt.Sprintf("stream-%d", i), "p"); !ok {
			t.Errorf("registry lost final tracker for stream-%d", i)
		}
	}
}

// writeRegistryTestConfig writes a two-pipeline stream config. "api" and "admin"
// share a tracker group; "collector" is a raw_forward pipeline whose
// rawForward flag is controlled by the caller so Reload can flip it.
func writeRegistryTestConfig(t *testing.T, path string, collectorRawForward bool) {
	t.Helper()
	raw := "false"
	if collectorRawForward {
		raw = "true"
	}
	body := fmt.Sprintf(`streams:
  - name: nginx
    pipelines:
      - name: api
        tracker_group: shared
        inputs: [{type: file, path: /dev/null}]
        outputs: [{type: file, path: /dev/null, format: fail2ban}]
      - name: admin
        tracker_group: shared
        inputs: [{type: file, path: /dev/null}]
        outputs: [{type: file, path: /dev/null, format: fail2ban}]
      - name: collector
        raw_forward: %s
        inputs: [{type: file, path: /dev/null}]
        outputs: [{type: file, path: /dev/null, format: fail2ban}]
`, raw)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

// newRegistryTestFactory builds a securityFactory the way main.go does, but
// against a real config file so Reload exercises the SIGHUP path end-to-end.
func newRegistryTestFactory(t *testing.T, ctx context.Context, path string, reg *trackerRegistry) *securityFactory {
	t.Helper()
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return &securityFactory{
		ctx:        ctx,
		path:       path,
		ipCache:    whitelist.NewIPCache(cfg.Whitelist.DNSCache),
		cfg:        cfg,
		streamName: "nginx",
		trackers:   make(map[string]*state.Tracker),
		registry:   reg,
	}
}

func TestSecurityFactoryRegistersSharedTrackerPerPipeline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	writeRegistryTestConfig(t, path, false)
	reg := newTrackerRegistry()
	f := newRegistryTestFactory(t, ctx, path, reg)

	if _, err := f.Build("nginx", "api", 0, f.shared); err != nil {
		t.Fatalf("Build api: %v", err)
	}
	if _, err := f.Build("nginx", "admin", 1, f.shared); err != nil {
		t.Fatalf("Build admin: %v", err)
	}

	apiTr, okA := reg.get("nginx", "api")
	adminTr, okB := reg.get("nginx", "admin")
	if !okA || !okB {
		t.Fatalf("expected both pipelines registered, got api=%v admin=%v", okA, okB)
	}
	// tracker_group sharing: both pipelines must point at the same tracker so
	// each reports the counts that actually serve it.
	if apiTr != adminTr {
		t.Error("pipelines in one tracker_group registered different trackers")
	}
}

func TestSecurityFactoryRawForwardPipelineNotRegistered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	writeRegistryTestConfig(t, path, true)
	reg := newTrackerRegistry()
	f := newRegistryTestFactory(t, ctx, path, reg)

	if _, err := f.Build("nginx", "collector", 2, f.shared); err != nil {
		t.Fatalf("Build collector: %v", err)
	}
	if _, ok := reg.get("nginx", "collector"); ok {
		t.Error("raw_forward pipeline registered a tracker; its gauge would report a frozen zero")
	}
}

func TestSecurityFactoryReloadFlipsRawForwardRegistration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	writeRegistryTestConfig(t, path, false)
	reg := newTrackerRegistry()
	f := newRegistryTestFactory(t, ctx, path, reg)

	old, err := f.Build("nginx", "collector", 2, f.shared)
	if err != nil {
		t.Fatalf("Build collector: %v", err)
	}
	if _, ok := reg.get("nginx", "collector"); !ok {
		t.Fatal("normal pipeline not registered after Build")
	}

	// SIGHUP flips the pipeline into raw_forward: the stale entry must go,
	// otherwise the gauge keeps reporting a tracker that no longer receives lines.
	writeRegistryTestConfig(t, path, true)
	next, err := f.Reload(old, ctx)
	if err != nil {
		t.Fatalf("Reload to raw_forward: %v", err)
	}
	if _, ok := reg.get("nginx", "collector"); ok {
		t.Error("stale tracker still registered after switching to raw_forward")
	}

	// Flipping back must re-register the same tracker the pipeline serves.
	writeRegistryTestConfig(t, path, false)
	if _, err := f.Reload(next, ctx); err != nil {
		t.Fatalf("Reload back to normal: %v", err)
	}
	got, ok := reg.get("nginx", "collector")
	if !ok {
		t.Fatal("pipeline not re-registered after leaving raw_forward")
	}
	if got != old.(*securityState).Tracker {
		t.Error("re-registered tracker differs from the one the pipeline serves")
	}
}
