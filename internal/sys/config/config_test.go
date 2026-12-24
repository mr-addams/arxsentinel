// ========================== Tests for config module ========================================
//   Verifies LoadConfig: defaults, YAML overrides, Duration parsing.
//
//   Test configs are complete (all section fields) — due to yaml.v3 partial merge limitation.
//   Sections absent from YAML retain Go defaults.

package config

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// ========================== Test: defaults without a file ====================================

func TestLoadConfig_Defaults(t *testing.T) {
	// Non-existent path → LoadConfig must return defaults without an error.
	// This allows the daemon to start out of the box without config.yaml.
	cfg, err := LoadConfig("/nonexistent/path/arxsentinel-test-config.yaml")
	if err != nil {
		t.Fatalf("non-existent config must return defaults without error, got: %v", err)
	}

	// ── Scoring ───────────────────────────────────────────────────────────────────────

	if cfg.Scoring.AlertThreshold != 50 {
		t.Errorf("Scoring.AlertThreshold: want 50, got %d", cfg.Scoring.AlertThreshold)
	}
	if cfg.Scoring.BanThreshold != 80 {
		t.Errorf("Scoring.BanThreshold: want 80, got %d", cfg.Scoring.BanThreshold)
	}
	if time.Duration(cfg.Scoring.ObservationWindow) != 300*time.Second {
		t.Errorf("Scoring.ObservationWindow: want 300s, got %v", time.Duration(cfg.Scoring.ObservationWindow))
	}
	if cfg.Scoring.Decay != "linear" {
		t.Errorf("Scoring.Decay: want linear, got %q", cfg.Scoring.Decay)
	}

	// ── State ─────────────────────────────────────────────────────────────────────────

	if time.Duration(cfg.State.GCInterval) != 60*time.Second {
		t.Errorf("State.GCInterval: want 60s, got %v", time.Duration(cfg.State.GCInterval))
	}
	if cfg.State.MaxTrackedIPs != 100000 {
		t.Errorf("State.MaxTrackedIPs: want 100000, got %d", cfg.State.MaxTrackedIPs)
	}

	// ── Detectors ─────────────────────────────────────────────────────────────────────

	if !cfg.Detectors.Probe.Enabled {
		t.Error("Detectors.Probe.Enabled: want true")
	}
	if cfg.Detectors.Probe.Score != 25 {
		t.Errorf("Detectors.Probe.Score: want 25, got %d", cfg.Detectors.Probe.Score)
	}
	if len(cfg.Detectors.Probe.Paths) == 0 {
		t.Error("Detectors.Probe.Paths: want non-empty list")
	}
	if !cfg.Detectors.Bruteforce.Enabled {
		t.Error("Detectors.Bruteforce.Enabled: want true")
	}
	if cfg.Detectors.Rate.Threshold != 100 {
		t.Errorf("Detectors.Rate.Threshold: want 100, got %d", cfg.Detectors.Rate.Threshold)
	}
	if cfg.Detectors.UserAgent.ScannerScore != 40 {
		t.Errorf("Detectors.UserAgent.ScannerScore: want 40, got %d", cfg.Detectors.UserAgent.ScannerScore)
	}
	if cfg.Detectors.UserAgent.EmptyUAScore != 30 {
		t.Errorf("Detectors.UserAgent.EmptyUAScore: want 30, got %d", cfg.Detectors.UserAgent.EmptyUAScore)
	}

	// ── Whitelist ─────────────────────────────────────────────────────────────────────

	if len(cfg.Whitelist.Bots) == 0 {
		t.Error("Whitelist.Bots: want non-empty list")
	}
	if time.Duration(cfg.Whitelist.DNSCache.PositiveTTL) != 24*time.Hour {
		t.Errorf("DNSCache.PositiveTTL: want 24h, got %v", time.Duration(cfg.Whitelist.DNSCache.PositiveTTL))
	}
	if time.Duration(cfg.Whitelist.DNSCache.NegativeTTL) != time.Hour {
		t.Errorf("DNSCache.NegativeTTL: want 1h, got %v", time.Duration(cfg.Whitelist.DNSCache.NegativeTTL))
	}

	// ── Logging ───────────────────────────────────────────────────────────────────────

	if cfg.Logging.Debug {
		t.Error("Logging.Debug: want false")
	}
	if !cfg.Logging.ConsoleColor {
		t.Error("Logging.ConsoleColor: want true")
	}
}

// ========================== Test: YAML overrides ==============================

func TestLoadConfig_Override(t *testing.T) {
	// YAML contains full sections for scoring and logging — partial sections are not tested
	// due to yaml.v3 limitation (partial section zeroes unmentioned fields).
	// Sections state and detectors are absent from YAML → must retain defaults.
	content := `
scoring:
  alert_threshold: 60
  ban_threshold: 90
  observation_window: "10m"
  decay: "linear"
logging:
  debug: true
  console_color: false
`
	f := writeTempYAML(t, content)
	defer os.Remove(f)

	cfg, err := LoadConfig(f)
	if err != nil {
		t.Fatalf("LoadConfig error: %v", err)
	}

	// ── Overridden values ─────────────────────────────────────────────────────

	if cfg.Scoring.AlertThreshold != 60 {
		t.Errorf("Scoring.AlertThreshold: want 60, got %d", cfg.Scoring.AlertThreshold)
	}
	if cfg.Scoring.BanThreshold != 90 {
		t.Errorf("Scoring.BanThreshold: want 90, got %d", cfg.Scoring.BanThreshold)
	}
	if time.Duration(cfg.Scoring.ObservationWindow) != 10*time.Minute {
		t.Errorf("Scoring.ObservationWindow: want 10m, got %v", time.Duration(cfg.Scoring.ObservationWindow))
	}
	if !cfg.Logging.Debug {
		t.Error("Logging.Debug: want true")
	}
	if cfg.Logging.ConsoleColor {
		t.Error("Logging.ConsoleColor: want false")
	}

	// ── Sections without YAML → retain defaults ──────────────────────────────────────────

	if cfg.State.MaxTrackedIPs != 100000 {
		t.Errorf("State.MaxTrackedIPs: want 100000 (default), got %d", cfg.State.MaxTrackedIPs)
	}
	if !cfg.Detectors.Probe.Enabled {
		t.Error("Detectors.Probe.Enabled: want true (default)")
	}
	if len(cfg.Whitelist.Bots) == 0 {
		t.Error("Whitelist.Bots: want non-empty (default)")
	}
}

// ========================== Test: Duration from YAML =====================================

func TestLoadConfig_Duration(t *testing.T) {
	content := `
state:
  gc_interval: "2m"
  max_tracked_ips: 50000
detectors:
  rate:
    enabled: true
    window: "30s"
    threshold: 100
    score: 25
whitelist:
  dns_cache:
    positive_ttl: "48h"
    negative_ttl: "30m"
    ip_list_refresh: "12h"
`
	f := writeTempYAML(t, content)
	defer os.Remove(f)

	cfg, err := LoadConfig(f)
	if err != nil {
		t.Fatalf("LoadConfig error: %v", err)
	}

	cases := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"State.GCInterval", time.Duration(cfg.State.GCInterval), 2 * time.Minute},
		{"Rate.Window", time.Duration(cfg.Detectors.Rate.Window), 30 * time.Second},
		{"DNSCache.PositiveTTL", time.Duration(cfg.Whitelist.DNSCache.PositiveTTL), 48 * time.Hour},
		{"DNSCache.NegativeTTL", time.Duration(cfg.Whitelist.DNSCache.NegativeTTL), 30 * time.Minute},
		{"DNSCache.IPListRefresh", time.Duration(cfg.Whitelist.DNSCache.IPListRefresh), 12 * time.Hour},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: want %v, got %v", c.name, c.want, c.got)
		}
	}
}

// ========================== Test: invalid YAML ======================================

func TestLoadConfig_InvalidYAML(t *testing.T) {
	f := writeTempYAML(t, "{ invalid yaml: [unclosed")
	defer os.Remove(f)

	_, err := LoadConfig(f)
	if err == nil {
		t.Error("invalid YAML must return an error")
	}
}

// ========================== Test: correctness of default bots ==========================

func TestLoadConfig_DefaultBots(t *testing.T) {
	cfg, err := LoadConfig("/nonexistent")
	if err != nil {
		t.Fatalf("LoadConfig with non-existent file must return defaults without error: %v", err)
	}

	// Verify that the key bots are present
	found := map[string]bool{}
	for _, b := range cfg.Whitelist.Bots {
		found[b.Name] = true
	}

	required := []string{"google", "bing", "yandex", "gptbot", "claudebot"}
	for _, name := range required {
		if !found[name] {
			t.Errorf("Whitelist.Bots: bot %q not found in defaults", name)
		}
	}

	// Google must use rdns_ipjson verification
	for _, b := range cfg.Whitelist.Bots {
		if b.Name == "google" {
			if b.VerifyMethod != "rdns_ipjson" {
				t.Errorf("google.VerifyMethod: want rdns_ipjson, got %q", b.VerifyMethod)
			}
			if len(b.UAPatterns) == 0 {
				t.Error("google.UAPatterns: want non-empty")
			}
		}
	}
}

// ========================== Test: stderr on missing config ========================

func TestLoadConfig_StderrOnMissingFile(t *testing.T) {
	// On ENOENT LoadConfig must write a message to stderr —
	// the operator must know the daemon is running on defaults, not their config.yaml.

	// Capture os.Stderr via pipe
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w

	LoadConfig("/nonexistent/path/arxsentinel-test-stderr.yaml")

	w.Close()
	os.Stderr = origStderr

	buf := make([]byte, 512)
	n, _ := r.Read(buf)
	output := string(buf[:n])

	if !strings.Contains(output, "not found, using defaults") {
		t.Errorf("stderr must contain 'not found, using defaults', got: %q", output)
	}
}

// ========================== Tests: regex parser config ================================

func TestLoadConfig_RegexParser(t *testing.T) {
	pattern := `(?P<remote_addr>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>[^"]+)" (?P<status>\d+) (?P<bytes_sent>\d+)`
	path := writeTempYAML(t, `
parser:
  log_format: "regex"
  regex_pattern: '`+pattern+`'
general:
  log_file: /var/log/nginx/access.log
output:
  threat_log: /var/log/arxsentinel/threats.log
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Parser.LogFormat != "regex" {
		t.Errorf("LogFormat: want %q, got %q", "regex", cfg.Parser.LogFormat)
	}
	if cfg.Parser.RegexPattern != pattern {
		t.Errorf("RegexPattern: want %q, got %q", pattern, cfg.Parser.RegexPattern)
	}
}

func TestLoadConfig_RegexPattern_DefaultEmpty(t *testing.T) {
	// Default config must have empty regex_pattern — no pattern pre-filled.
	cfg, _ := LoadConfig("/nonexistent/defaults-only.yaml")
	if cfg.Parser.RegexPattern != "" {
		t.Errorf("RegexPattern default: want empty, got %q", cfg.Parser.RegexPattern)
	}
}

// ========================== Tests: profile config =====================================

func TestLoadConfig_Profile(t *testing.T) {
	path := writeTempYAML(t, `
parser:
  profile: "apache"
general:
  log_file: /var/log/apache2/access.log
output:
  threat_log: /var/log/arxsentinel/threats.log
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Parser.Profile != "apache" {
		t.Errorf("Parser.Profile: want %q, got %q", "apache", cfg.Parser.Profile)
	}
}

func TestLoadConfig_ProfileDefault(t *testing.T) {
	// Default config must have empty profile — no profile pre-filled.
	cfg, _ := LoadConfig("/nonexistent/defaults-only.yaml")
	if cfg.Parser.Profile != "" {
		t.Errorf("Parser.Profile default: want empty, got %q", cfg.Parser.Profile)
	}
}

// ========================== Tests: multi-stream config ================================

func TestLoadConfig_BackwardCompat_SingleStream(t *testing.T) {
	// Classic general.log_file must be converted to a single unnamed stream.
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
output:
  threat_log: /var/log/arxsentinel/threats.log
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Streams) != 1 {
		t.Fatalf("Streams: want 1, got %d", len(cfg.Streams))
	}
	s := cfg.Streams[0]
	if s.Name != "" {
		t.Errorf("Streams[0].Name: want empty string, got %q", s.Name)
	}
	if s.LogFile != "/var/log/nginx/access.log" {
		t.Errorf("Streams[0].LogFile: want %q, got %q", "/var/log/nginx/access.log", s.LogFile)
	}
	if s.ThreatLog != "/var/log/arxsentinel/threats.log" {
		t.Errorf("Streams[0].ThreatLog: want %q, got %q", "/var/log/arxsentinel/threats.log", s.ThreatLog)
	}
}

func TestLoadConfig_MultiStream(t *testing.T) {
	// Explicit streams: block must produce one StreamConfig per entry.
	path := writeTempYAML(t, `
streams:
  - name: site1
    log_file: /var/log/nginx/site1.access.log
    threat_log: /var/log/arxsentinel/site1.threats.log
  - name: site2
    log_file: /var/log/nginx/site2.access.log
    threat_log: /var/log/arxsentinel/site2.threats.log
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Streams) != 2 {
		t.Fatalf("Streams: want 2, got %d", len(cfg.Streams))
	}
	if cfg.Streams[0].Name != "site1" {
		t.Errorf("Streams[0].Name: want %q, got %q", "site1", cfg.Streams[0].Name)
	}
	if cfg.Streams[1].LogFile != "/var/log/nginx/site2.access.log" {
		t.Errorf("Streams[1].LogFile: want %q, got %q",
			"/var/log/nginx/site2.access.log", cfg.Streams[1].LogFile)
	}
}

func TestLoadConfig_MutualExclusion(t *testing.T) {
	// Combining general.log_file and streams: must return an error.
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
streams:
  - name: site1
    log_file: /var/log/nginx/site1.access.log
    threat_log: /var/log/arxsentinel/site1.threats.log
output:
  threat_log: /var/log/arxsentinel/threats.log
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig: want error for combining general.log_file and streams:, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("error must mention 'mutually exclusive', got: %v", err)
	}
}

func TestLoadConfig_StreamMissingLogFile(t *testing.T) {
	// A stream without log_file must fail validation.
	path := writeTempYAML(t, `
streams:
  - name: site1
    threat_log: /var/log/arxsentinel/site1.threats.log
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig: want error for missing log_file, got nil")
	}
}

func TestLoadConfig_StreamMissingThreatLog(t *testing.T) {
	// A stream without threat_log must fail validation.
	path := writeTempYAML(t, `
streams:
  - name: site1
    log_file: /var/log/nginx/site1.access.log
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig: want error for missing threat_log, got nil")
	}
}

// ========================== Tests: env var overrides =================================

func TestEnvOverride_StringAndInt(t *testing.T) {
	// String and int fields are overridden by env vars.
	t.Setenv("ARXSENTINEL_GENERAL_PID_FILE", "/tmp/test.pid")
	t.Setenv("ARXSENTINEL_SCORING_ALERT_THRESHOLD", "65")
	t.Setenv("ARXSENTINEL_SCORING_BAN_THRESHOLD", "95")
	t.Setenv("ARXSENTINEL_METRICS_LISTEN_ADDR", ":9999")

	cfg, err := LoadConfig("/nonexistent/env-override-test.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if cfg.General.PIDFile != "/tmp/test.pid" {
		t.Errorf("PIDFile: want /tmp/test.pid, got %q", cfg.General.PIDFile)
	}
	if cfg.Scoring.AlertThreshold != 65 {
		t.Errorf("AlertThreshold: want 65, got %d", cfg.Scoring.AlertThreshold)
	}
	if cfg.Scoring.BanThreshold != 95 {
		t.Errorf("BanThreshold: want 95, got %d", cfg.Scoring.BanThreshold)
	}
	if cfg.Metrics.ListenAddr != ":9999" {
		t.Errorf("ListenAddr: want :9999, got %q", cfg.Metrics.ListenAddr)
	}
}

func TestEnvOverride_Bool(t *testing.T) {
	// Boolean env vars accept "true"/"false"/"1"/"0".
	t.Setenv("ARXSENTINEL_LOGGING_DEBUG", "true")
	t.Setenv("ARXSENTINEL_LOGGING_CONSOLE_COLOR", "0")
	t.Setenv("ARXSENTINEL_METRICS_ENABLED", "1")

	cfg, err := LoadConfig("/nonexistent/env-bool-test.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if !cfg.Logging.Debug {
		t.Error("Logging.Debug: want true")
	}
	if cfg.Logging.ConsoleColor {
		t.Error("Logging.ConsoleColor: want false")
	}
	if !cfg.Metrics.Enabled {
		t.Error("Metrics.Enabled: want true")
	}
}

func TestEnvOverride_Duration(t *testing.T) {
	// Duration fields accept Go duration strings (e.g. "2m", "45s").
	t.Setenv("ARXSENTINEL_SCORING_OBSERVATION_WINDOW", "10m")
	t.Setenv("ARXSENTINEL_STATE_GC_INTERVAL", "45s")
	t.Setenv("ARXSENTINEL_WHITELIST_DNS_VERIFY_TIMEOUT", "5s")

	cfg, err := LoadConfig("/nonexistent/env-dur-test.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if time.Duration(cfg.Scoring.ObservationWindow) != 10*time.Minute {
		t.Errorf("ObservationWindow: want 10m, got %v", time.Duration(cfg.Scoring.ObservationWindow))
	}
	if time.Duration(cfg.State.GCInterval) != 45*time.Second {
		t.Errorf("GCInterval: want 45s, got %v", time.Duration(cfg.State.GCInterval))
	}
	if time.Duration(cfg.Whitelist.DNSVerifyTimeout) != 5*time.Second {
		t.Errorf("DNSVerifyTimeout: want 5s, got %v", time.Duration(cfg.Whitelist.DNSVerifyTimeout))
	}
}

func TestEnvOverride_CSV(t *testing.T) {
	// Comma-separated env vars replace the corresponding slice.
	t.Setenv("ARXSENTINEL_WHITELIST_CUSTOM_IPS", "1.2.3.4, 5.6.7.8")
	t.Setenv("ARXSENTINEL_WHITELIST_CUSTOM_CIDRS", "10.0.0.0/8,192.168.0.0/16")

	cfg, err := LoadConfig("/nonexistent/env-csv-test.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if len(cfg.Whitelist.Custom.IPs) != 2 {
		t.Fatalf("Custom.IPs: want 2 entries, got %d: %v", len(cfg.Whitelist.Custom.IPs), cfg.Whitelist.Custom.IPs)
	}
	if cfg.Whitelist.Custom.IPs[0] != "1.2.3.4" || cfg.Whitelist.Custom.IPs[1] != "5.6.7.8" {
		t.Errorf("Custom.IPs: want [1.2.3.4 5.6.7.8], got %v", cfg.Whitelist.Custom.IPs)
	}
	if len(cfg.Whitelist.Custom.CIDRs) != 2 {
		t.Fatalf("Custom.CIDRs: want 2 entries, got %d: %v", len(cfg.Whitelist.Custom.CIDRs), cfg.Whitelist.Custom.CIDRs)
	}
}

func TestEnvOverride_EmptyEnvLeavesYAMLIntact(t *testing.T) {
	// Both "not set" and "explicitly empty" env vars must leave YAML values unchanged.
	// ARXSENTINEL_SCORING_ALERT_THRESHOLD is explicitly set to "" — must not zero the field.
	t.Setenv("ARXSENTINEL_SCORING_ALERT_THRESHOLD", "")

	path := writeTempYAML(t, `
scoring:
  alert_threshold: 70
  ban_threshold: 100
  observation_window: "15m"
  decay: "linear"
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	if cfg.Scoring.AlertThreshold != 70 {
		t.Errorf("AlertThreshold: want 70 (from YAML), got %d", cfg.Scoring.AlertThreshold)
	}
	if cfg.Scoring.BanThreshold != 100 {
		t.Errorf("BanThreshold: want 100 (from YAML), got %d", cfg.Scoring.BanThreshold)
	}
}

func TestEnvOverride_EnvWinsOverYAML(t *testing.T) {
	// Env vars take priority over YAML values.
	t.Setenv("ARXSENTINEL_SCORING_ALERT_THRESHOLD", "55")
	t.Setenv("ARXSENTINEL_SCORING_BAN_THRESHOLD", "88")

	path := writeTempYAML(t, `
scoring:
  alert_threshold: 70
  ban_threshold: 100
  observation_window: "15m"
  decay: "linear"
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	// Env overrides YAML.
	if cfg.Scoring.AlertThreshold != 55 {
		t.Errorf("AlertThreshold: want 55 (from env), got %d", cfg.Scoring.AlertThreshold)
	}
	if cfg.Scoring.BanThreshold != 88 {
		t.Errorf("BanThreshold: want 88 (from env), got %d", cfg.Scoring.BanThreshold)
	}
	// Unset env var → YAML value preserved.
	if time.Duration(cfg.Scoring.ObservationWindow) != 15*time.Minute {
		t.Errorf("ObservationWindow: want 15m (from YAML), got %v", time.Duration(cfg.Scoring.ObservationWindow))
	}
}

func TestEnvOverride_InvalidIP(t *testing.T) {
	// An invalid IP address in ARXSENTINEL_WHITELIST_CUSTOM_IPS must return an error.
	t.Setenv("ARXSENTINEL_WHITELIST_CUSTOM_IPS", "1.2.3.4,not-an-ip")

	_, err := LoadConfig("/nonexistent/env-bad-ip.yaml")
	if err == nil {
		t.Error("expected error for invalid IP address, got nil")
	}
}

func TestEnvOverride_InvalidCIDR(t *testing.T) {
	// An invalid CIDR block in ARXSENTINEL_WHITELIST_CUSTOM_CIDRS must return an error.
	t.Setenv("ARXSENTINEL_WHITELIST_CUSTOM_CIDRS", "10.0.0.0/8,not-a-cidr")

	_, err := LoadConfig("/nonexistent/env-bad-cidr.yaml")
	if err == nil {
		t.Error("expected error for invalid CIDR, got nil")
	}
}

func TestEnvOverride_InvalidBool(t *testing.T) {
	// An unrecognized boolean value must return an error.
	t.Setenv("ARXSENTINEL_LOGGING_DEBUG", "yes")

	_, err := LoadConfig("/nonexistent/env-bad-bool.yaml")
	if err == nil {
		t.Error("expected error for invalid bool env var, got nil")
	}
}

func TestEnvOverride_InvalidInt(t *testing.T) {
	// A non-integer value for an int field must return an error.
	t.Setenv("ARXSENTINEL_SCORING_ALERT_THRESHOLD", "abc")

	_, err := LoadConfig("/nonexistent/env-bad-int.yaml")
	if err == nil {
		t.Error("expected error for invalid int env var, got nil")
	}
}

func TestEnvOverride_InvalidDuration(t *testing.T) {
	// An unparsable duration must return an error.
	t.Setenv("ARXSENTINEL_STATE_GC_INTERVAL", "notaduration")

	_, err := LoadConfig("/nonexistent/env-bad-dur.yaml")
	if err == nil {
		t.Error("expected error for invalid duration env var, got nil")
	}
}

// ========================== Test: BadBot defaults and env overrides ====================

func TestBadBotConfig_Defaults(t *testing.T) {
	cfg, err := LoadConfig("/nonexistent/badbot-test.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	bb := cfg.Detectors.BadBot
	if !bb.Enabled {
		t.Error("BadBot.Enabled: want true")
	}
	if bb.Score != 60 {
		t.Errorf("BadBot.Score: want 60, got %d", bb.Score)
	}
	if !bb.CheckUA {
		t.Error("BadBot.CheckUA: want true")
	}
	if bb.CheckReferrer {
		t.Error("BadBot.CheckReferrer: want false")
	}
}

func TestBlocklistConfig_Defaults(t *testing.T) {
	// Blocklist URLs are defined exclusively in config.yaml, not in Go defaults.
	// The Go default provides an empty list; users supply URLs via their yaml file.
	// This test verifies that the Go default is a clean slate (no hardcoded URLs).
	cfg, err := LoadConfig("/nonexistent/blocklist-defaults-test.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	bl := cfg.Blocklist
	if bl.Storage != "" {
		t.Errorf("Blocklist.Storage: want empty (in-memory), got %q", bl.Storage)
	}
	// Go defaults carry no lists — URLs live only in config.yaml.
	if len(bl.Lists) != 0 {
		t.Errorf("Blocklist.Lists: want 0 in Go defaults (URLs in yaml), got %d", len(bl.Lists))
	}
}

func TestBadBotConfig_EnvOverride(t *testing.T) {
	t.Setenv("ARXSENTINEL_DETECTORS_BADBOT_ENABLED", "false")
	t.Setenv("ARXSENTINEL_DETECTORS_BADBOT_SCORE", "99")
	t.Setenv("ARXSENTINEL_DETECTORS_BADBOT_CHECK_UA", "false")
	t.Setenv("ARXSENTINEL_DETECTORS_BADBOT_CHECK_REFERRER", "true")

	cfg, err := LoadConfig("/nonexistent/badbot-env-test.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	bb := cfg.Detectors.BadBot
	if bb.Enabled {
		t.Error("BadBot.Enabled: want false")
	}
	if bb.Score != 99 {
		t.Errorf("BadBot.Score: want 99, got %d", bb.Score)
	}
	if bb.CheckUA {
		t.Error("BadBot.CheckUA: want false")
	}
	if !bb.CheckReferrer {
		t.Error("BadBot.CheckReferrer: want true")
	}
}

func TestBlocklistConfig_EnvStorageOverride(t *testing.T) {
	// ARXSENTINEL_BLOCKLIST_STORAGE overrides the bbolt storage path for container deployments.
	t.Setenv("ARXSENTINEL_BLOCKLIST_STORAGE", "/tmp/custom-blocklist.db")

	cfg, err := LoadConfig("/nonexistent/blocklist-env-test.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Blocklist.Storage != "/tmp/custom-blocklist.db" {
		t.Errorf("Blocklist.Storage: want /tmp/custom-blocklist.db, got %q", cfg.Blocklist.Storage)
	}
}

// ── BadBot: validateConfig ────────────────────────────────────────────────────────────

func TestBadBotConfig_ValidateZeroScore(t *testing.T) {
	// score=0 must fail validation even though sources/refresh now live in blocklist:.
	path := writeTempYAML(t, `
detectors:
  badbot:
    enabled: true
    score: 0
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "badbot.score") {
		t.Errorf("want error about badbot.score, got: %v", err)
	}
}

func TestBlocklistConfig_ValidateZeroRefreshInterval(t *testing.T) {
	// A list with refresh_interval=0 must fail validation (causes ticker panic).
	path := writeTempYAML(t, `
blocklist:
  lists:
    - name: test-list
      refresh_interval: 0s
      sources:
        - url: http://example.com/list.txt
          format: plain_text
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "refresh_interval") {
		t.Errorf("want error about refresh_interval, got: %v", err)
	}
}

func TestBlocklistConfig_ValidateEmptySources(t *testing.T) {
	// A list without sources must fail validation.
	path := writeTempYAML(t, `
blocklist:
  lists:
    - name: test-list
      refresh_interval: 24h
      sources: []
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "source") {
		t.Errorf("want error about missing sources, got: %v", err)
	}
}

func TestBlocklistConfig_ValidateEmptyListName(t *testing.T) {
	// A list with empty name must fail validation.
	path := writeTempYAML(t, `
blocklist:
  lists:
    - name: ""
      refresh_interval: 24h
      sources:
        - url: http://example.com/list.txt
          format: plain_text
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("want error about empty name, got: %v", err)
	}
}

func TestBlocklistConfig_ValidateEmptySourceURL(t *testing.T) {
	// A source with empty URL must fail validation.
	path := writeTempYAML(t, `
blocklist:
  lists:
    - name: test-list
      refresh_interval: 24h
      sources:
        - url: ""
          format: plain_text
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "url") {
		t.Errorf("want error about empty source URL, got: %v", err)
	}
}

// ========================== Tests: chain_guard config =================================

func TestDefaultConfig_ChainGuard(t *testing.T) {
	// Chain guard is disabled by default — enabled requires warnings_log which has no safe default.
	// When enabled, Cloudflare and bogon checks are active with sensible defaults.
	cfg, err := LoadConfig("/nonexistent/chain-guard-defaults.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cg := cfg.ChainGuard
	if cg.Enabled {
		t.Error("ChainGuard.Enabled: want false (disabled by default — requires warnings_log)")
	}
	if cg.WarningsLog != "" {
		t.Errorf("ChainGuard.WarningsLog: want empty string (default), got %q", cg.WarningsLog)
	}
	if !cg.Cloudflare.Enabled {
		t.Error("ChainGuard.Cloudflare.Enabled: want true")
	}
	if time.Duration(cg.Cloudflare.RefreshInterval) != 24*time.Hour {
		t.Errorf("ChainGuard.Cloudflare.RefreshInterval: want 24h, got %v", time.Duration(cg.Cloudflare.RefreshInterval))
	}
	if len(cg.Cloudflare.Sources) != 2 {
		t.Fatalf("ChainGuard.Cloudflare.Sources: want 2 default sources, got %d", len(cg.Cloudflare.Sources))
	}
	if !strings.Contains(cg.Cloudflare.Sources[0], "cloudflare.com") {
		t.Errorf("ChainGuard.Cloudflare.Sources[0]: want Cloudflare URL, got %q", cg.Cloudflare.Sources[0])
	}
	if !cg.Bogon.Enabled {
		t.Error("ChainGuard.Bogon.Enabled: want true")
	}
}

func TestValidateConfig_ChainGuard_MissingWarningsLog(t *testing.T) {
	// enabled=true with empty warnings_log must fail validation —
	// there is nowhere to write infrastructure alerts.
	path := writeTempYAML(t, `
chain_guard:
  enabled: true
  warnings_log: ""
  cloudflare:
    enabled: true
    refresh_interval: 24h
    sources:
      - https://www.cloudflare.com/ips-v4/
      - https://www.cloudflare.com/ips-v6/
  bogon:
    enabled: true
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "chain_guard.warnings_log") {
		t.Errorf("want error about chain_guard.warnings_log, got: %v", err)
	}
}

func TestValidateConfig_ChainGuard_EmptySources(t *testing.T) {
	// cloudflare check enabled with empty sources list must fail validation —
	// the checker would never fetch fresh ranges and never signal the operator about stale data.
	path := writeTempYAML(t, `
chain_guard:
  enabled: true
  warnings_log: /var/log/arxsentinel/warnings.log
  cloudflare:
    enabled: true
    refresh_interval: 24h
    sources: []
  bogon:
    enabled: true
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "chain_guard.cloudflare.sources") {
		t.Errorf("want error about chain_guard.cloudflare.sources, got: %v", err)
	}
}

func TestValidateConfig_ChainGuard_Disabled_NoWarningsLog(t *testing.T) {
	// disabled chain_guard with empty warnings_log must NOT return an error —
	// the warnings file is irrelevant when chain guard is off.
	path := writeTempYAML(t, `
chain_guard:
  enabled: false
  warnings_log: ""
  cloudflare:
    enabled: true
    refresh_interval: 24h
    sources:
      - https://www.cloudflare.com/ips-v4/
      - https://www.cloudflare.com/ips-v6/
  bogon:
    enabled: true
`)
	_, err := LoadConfig(path)
	if err != nil {
		t.Errorf("disabled chain_guard with empty warnings_log must not return error, got: %v", err)
	}
}

// ========================== Tests: Pipeline-level executors (Flow #041) ================

// TestPipelineExecutors_ParseYAML verifies that a pipeline with per-pipeline executors
// is parsed correctly and the field is populated.
// TestTopLevelExecutors_ParseYAML verifies that top-level executors: section is parsed.
// Flow #042: executors are top-level autonomous entities, not pipeline-level.
func TestTopLevelExecutors_ParseYAML(t *testing.T) {
	path := writeTempYAML(t, `
executors:
  - name: cf-main
    type: cloudflare
    sources:
      - name: cf-main
    config:
      api_token: test
      account_id: test
      list_id: test
streams:
  - name: test
    inputs:
      - type: stdin
    outputs:
      - type: stdout
        format: json
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Executors) != 1 {
		t.Fatalf("want 1 top-level executor, got %d", len(cfg.Executors))
	}
	if cfg.Executors[0].Name != "cf-main" {
		t.Errorf("executor name: want %q, got %q", "cf-main", cfg.Executors[0].Name)
	}
	if cfg.Executors[0].Type != "cloudflare" {
		t.Errorf("executor type: want %q, got %q", "cloudflare", cfg.Executors[0].Type)
	}
	if len(cfg.Executors[0].Sources) != 1 || cfg.Executors[0].Sources[0].Name != "cf-main" {
		t.Errorf("executor sources: want [{cf-main}], got %v", cfg.Executors[0].Sources)
	}
}

// TestTopLevelExecutors_DuplicateNames verifies that duplicate executor names fail validation.
func TestTopLevelExecutors_DuplicateNames(t *testing.T) {
	path := writeTempYAML(t, `
executors:
  - name: dup
    type: cloudflare
    config:
      api_token: t
      account_id: a
      list_id: l
  - name: dup
    type: cloudflare
    config:
      api_token: t
      account_id: a
      list_id: l
streams:
  - name: test
    inputs:
      - type: stdin
    outputs:
      - type: stdout
        format: json
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("want error for duplicate executor name, got nil")
	}
	if !strings.Contains(err.Error(), "duplicate executor name") {
		t.Errorf("error should mention duplicate executor name, got: %v", err)
	}
}

// ========================== Tests: Pipeline Abstraction (Flow #034) ===================

// TestPipelineConfig_ParseYAML verifies that a multi-pipeline YAML config is parsed correctly.
func TestPipelineConfig_ParseYAML(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: nginx-monitoring
    pipelines:
      - name: api-scanner
        tracker_group: web
        inputs:
          - type: stdin
        outputs:
          - type: stdout
            format: json
        detectors:
          probe:
            enabled: true
          rate:
            enabled: false
      - name: admin-watcher
        tracker_group: web
        inputs:
          - type: stdin
        outputs:
          - type: stdout
            format: fail2ban
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Streams) != 1 {
		t.Fatalf("want 1 stream, got %d", len(cfg.Streams))
	}
	s := cfg.Streams[0]
	if s.Name != "nginx-monitoring" {
		t.Errorf("stream name: want %q, got %q", "nginx-monitoring", s.Name)
	}
	if len(s.Pipelines) != 2 {
		t.Fatalf("want 2 pipelines, got %d", len(s.Pipelines))
	}

	p0 := s.Pipelines[0]
	if p0.Name != "api-scanner" {
		t.Errorf("pipelines[0].name: want %q, got %q", "api-scanner", p0.Name)
	}
	if p0.TrackerGroup != "web" {
		t.Errorf("pipelines[0].tracker_group: want %q, got %q", "web", p0.TrackerGroup)
	}
	if len(p0.Inputs) != 1 || p0.Inputs[0].Type != "stdin" {
		t.Errorf("pipelines[0].inputs: want [{stdin}], got %v", p0.Inputs)
	}
	if len(p0.Outputs) != 1 || p0.Outputs[0].Format != "json" {
		t.Errorf("pipelines[0].outputs: want [{stdout json}], got %v", p0.Outputs)
	}
	// Detector config is present.
	if p0.Detectors == nil {
		t.Fatal("pipelines[0].detectors: want non-nil map")
	}
	probeD, ok := p0.Detectors["probe"]
	if !ok {
		t.Fatal("pipelines[0].detectors[probe]: missing")
	}
	if !probeD.Enabled {
		t.Error("pipelines[0].detectors[probe].enabled: want true")
	}
	rateD, ok := p0.Detectors["rate"]
	if !ok {
		t.Fatal("pipelines[0].detectors[rate]: missing")
	}
	if rateD.Enabled {
		t.Error("pipelines[0].detectors[rate].enabled: want false")
	}

	p1 := s.Pipelines[1]
	if p1.Name != "admin-watcher" {
		t.Errorf("pipelines[1].name: want %q, got %q", "admin-watcher", p1.Name)
	}
	if p1.TrackerGroup != "web" {
		t.Errorf("pipelines[1].tracker_group: want %q, got %q", "web", p1.TrackerGroup)
	}
}

// TestMigrate_AutoWrap verifies that a stream with inputs/outputs but no pipelines
// is automatically wrapped into Pipelines[0] by Migrate().
func TestMigrate_AutoWrap(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: legacy
    inputs:
      - type: stdin
    outputs:
      - type: stdout
        format: fail2ban
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	s := cfg.Streams[0]
	if len(s.Pipelines) != 1 {
		t.Fatalf("want Pipelines auto-wrapped to len=1, got %d", len(s.Pipelines))
	}
	p := s.Pipelines[0]
	if p.Name != "" {
		t.Errorf("auto-wrapped pipeline name: want empty, got %q", p.Name)
	}
	if p.TrackerGroup != "" {
		t.Errorf("auto-wrapped tracker_group: want empty, got %q", p.TrackerGroup)
	}
	if len(p.Inputs) != 1 || p.Inputs[0].Type != "stdin" {
		t.Errorf("auto-wrapped inputs: want [{stdin}], got %v", p.Inputs)
	}
	if len(p.Outputs) != 1 || p.Outputs[0].Format != "fail2ban" {
		t.Errorf("auto-wrapped outputs: want [{stdout fail2ban}], got %v", p.Outputs)
	}
}

// TestMigrate_NewSyntax_NotWrapped verifies that a stream with pipelines: already set
// is not auto-wrapped — the explicit pipelines take precedence.
func TestMigrate_NewSyntax_NotWrapped(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: explicit
    pipelines:
      - name: only
        inputs:
          - type: stdin
        outputs:
          - type: stdout
            format: json
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	s := cfg.Streams[0]
	if len(s.Pipelines) != 1 {
		t.Fatalf("want exactly 1 explicit pipeline, got %d", len(s.Pipelines))
	}
	if s.Pipelines[0].Name != "only" {
		t.Errorf("pipeline name: want %q, got %q", "only", s.Pipelines[0].Name)
	}
}

// TestValidate_DuplicatePipelineNames verifies that two pipelines with the same name
// within a stream are rejected.
func TestValidate_DuplicatePipelineNames(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: s
    pipelines:
      - name: dup
        inputs:
          - type: stdin
        outputs:
          - type: stdout
            format: json
      - name: dup
        inputs:
          - type: stdin
        outputs:
          - type: stdout
            format: json
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("want error for duplicate pipeline name, got nil")
	}
	if !strings.Contains(err.Error(), "duplicate pipeline name") {
		t.Errorf("error should mention duplicate pipeline name, got: %v", err)
	}
}

// TestMigrate_LegacyLogFile_AutoWrapped verifies the full legacy path:
// general.log_file → stream synthesized → Migrate → Pipelines[0].
func TestMigrate_LegacyLogFile_AutoWrapped(t *testing.T) {
	// Non-existent config → defaults applied → single auto-wrapped pipeline.
	cfg, err := LoadConfig("/nonexistent/arxsentinel-pipeline-test.yaml")
	if err != nil {
		t.Fatalf("LoadConfig with defaults: %v", err)
	}
	if len(cfg.Streams) != 1 {
		t.Fatalf("want 1 stream, got %d", len(cfg.Streams))
	}
	s := cfg.Streams[0]
	if len(s.Pipelines) != 1 {
		t.Fatalf("want 1 auto-wrapped pipeline, got %d", len(s.Pipelines))
	}
	p := s.Pipelines[0]
	if len(p.Inputs) == 0 {
		t.Error("auto-wrapped pipeline must have inputs from default log_file")
	}
	if len(p.Outputs) == 0 {
		t.Error("auto-wrapped pipeline must have outputs from default threat_log")
	}
}

// TestValidate_PipelineMissingOutputs verifies that a pipeline with inputs but no outputs
// is rejected — a pipeline with no outputs silently drops all threat events.
func TestValidate_PipelineMissingOutputs(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: broken
    inputs:
      - type: stdin
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("want error for pipeline with no outputs, got nil")
	}
	if !strings.Contains(err.Error(), "output") {
		t.Errorf("error should mention outputs, got: %v", err)
	}
}

// TestValidate_PipelineMissingInputs verifies that a pipeline with outputs but no inputs
// is rejected.
func TestValidate_PipelineMissingInputs(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: broken
    outputs:
      - type: stdout
        format: fail2ban
`)
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("want error for pipeline with no inputs, got nil")
	}
	if !strings.Contains(err.Error(), "input") {
		t.Errorf("error should mention inputs, got: %v", err)
	}
}

// ========================== Helper ====================================================

// writeTempYAML creates a temporary file with the given content and returns its path.
func writeTempYAML(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp("", "arxsentinel-test-*.yaml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("writing to temp file: %v", err)
	}
	f.Close()
	return f.Name()
}

// ++++++++++++++++++++++++++ ProcessorConfig backward compatibility +++++++++++++++++++
//   Flow 085 (H11) introduced stream-level and pipeline-level processors: blocks.
//   The three tests below ensure that a config without a processors: block (the
//   pre-H11 format), an empty processors list, and a migrated stream-level list
//   all leave Pipelines[0].Processors in a state that downstream wire-up code can
//   iterate safely.

// TestProcessorConfig_BackwardCompat verifies that an old config without processors:
// still loads and migrates without panic. Pipelines[0].Processors stays nil,
// which is the backward-compatible "no processors" state.
func TestProcessorConfig_BackwardCompat(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: legacy
    inputs:
      - type: stdin
    outputs:
      - type: stdout
        format: fail2ban
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Streams) == 0 || len(cfg.Streams[0].Pipelines) == 0 {
		t.Fatal("expected at least one stream and one pipeline after Migrate()")
	}
	p := cfg.Streams[0].Pipelines[0]
	if p.Processors != nil {
		t.Errorf("backward-compat config: want nil Processors, got %v", p.Processors)
	}
}

// TestProcessorConfig_EmptyList verifies that processors: [] on a stream does not
// cause a panic or error. Migrate skips empty lists (nothing to inherit), so
// the pipeline's Processors remains nil — range nil is safe in Go.
func TestProcessorConfig_EmptyList(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: legacy-empty
    processors: []
    inputs:
      - type: stdin
    outputs:
      - type: stdout
        format: fail2ban
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Streams) == 0 || len(cfg.Streams[0].Pipelines) == 0 {
		t.Fatal("expected at least one stream and one pipeline after Migrate()")
	}
	p := cfg.Streams[0].Pipelines[0]
	// Migrate skips propagation when stream.Processors is empty — pipeline stays nil.
	// range nil is safe: verify no panic.
	if len(p.Processors) != 0 {
		t.Errorf("empty processors: list: want len 0, got %d", len(p.Processors))
	}
	for _, proc := range p.Processors {
		_ = proc
	}
}

// TestProcessorConfig_Migrate_Propagates verifies that a stream-level processors:
// list is propagated into pipelines with nil Processors by Migrate/LoadConfig.
func TestProcessorConfig_Migrate_Propagates(t *testing.T) {
	path := writeTempYAML(t, `
streams:
  - name: with-waf
    processors:
      - plugin: waf
        params:
          waf_config:
            rules:
              - name: test
                expression: 'http.path contains "/test"'
                action: drop
    inputs:
      - type: stdin
    outputs:
      - type: stdout
        format: fail2ban
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Streams) == 0 || len(cfg.Streams[0].Pipelines) == 0 {
		t.Fatal("expected at least one stream and one pipeline after Migrate()")
	}
	procs := cfg.Streams[0].Pipelines[0].Processors
	if len(procs) != 1 {
		t.Fatalf("want 1 propagated processor, got %d", len(procs))
	}
	if procs[0].Plugin != "waf" {
		t.Errorf("propagated processor plugin: want %q, got %q", "waf", procs[0].Plugin)
	}
}

// ========================== Flow 093 — TransportConfig + wiring validation ====

func TestValidateConfig_Transport_DisabledOK(t *testing.T) {
	// Absent/disabled transport: block must not error — transport is fully
	// optional (D21).
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
`)
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("LoadConfig with no transport: block: %v, want nil", err)
	}
}

func TestValidateConfig_Transport_EnabledMissingFields(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  pairing_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "transport.identity") {
		t.Errorf("want error about transport.identity, got: %v", err)
	}
}

func TestValidateConfig_Transport_EnabledValid(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  peers:
    - host: node-b.internal:4097
  pairing_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`)
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("LoadConfig with valid transport: block: %v, want nil", err)
	}
}

// TestValidateConfig_Transport_PeersRequirePairingSecret is the arx-core
// v0.6.1 (Flow 006 Decision 2) mesh-wide admission-secret requirement,
// mirrored at arxsentinel's own config-validation layer (same pattern as
// identity/known_nodes/listen/peers[].host above): a non-empty peers list
// without pairing_secret must fail at config-load time, not silently reach
// transport.New only to fail there with a less-specific error.
func TestValidateConfig_Transport_PeersRequirePairingSecret(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  peers:
    - host: node-b.internal:4097
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "transport.pairing_secret") {
		t.Errorf("want error about transport.pairing_secret, got: %v", err)
	}
}

// TestValidateConfig_Transport_EmptyPeersStillRequirePairingSecret confirms
// pairing_secret is required whenever enabled is true, even with empty peers:
// a recv-only node checks its own secret against inbound callers.
func TestValidateConfig_Transport_EmptyPeersStillRequirePairingSecret(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "transport.pairing_secret") {
		t.Errorf("want error about transport.pairing_secret, got: %v", err)
	}
}

// TestValidateConfig_Transport_PairingSecretFormat verifies the mandatory hex
// encoding and minimum decoded length (arx-core v0.10.1+). Error messages must
// name the YAML key and never echo the secret value.
func TestValidateConfig_Transport_PairingSecretFormat(t *testing.T) {
	// 62 hex chars = 31 bytes, one byte short of the required 32.
	shortHex := strings.Repeat("ab", 31)
	// 65 chars: valid hex alphabet but odd length, so hex.DecodeString fails.
	oddHex := strings.Repeat("a", 65)
	cases := []struct {
		name    string
		secret  string
		wantErr bool
	}{
		{"non-hex placeholder", "CHANGE-ME-shared-mesh-secret", true},
		{"31 bytes", shortHex, true},
		{"odd-length hex", oddHex, true},
		{"64 lowercase hex chars", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false},
		{"64 uppercase hex chars", "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempYAML(t, fmt.Sprintf(`
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  pairing_secret: "%s"
`, tc.secret))
			defer os.Remove(path)
			_, err := LoadConfig(path)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("LoadConfig: %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "transport.pairing_secret") {
				t.Fatalf("want error about transport.pairing_secret, got: %v", err)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Errorf("error must not include the secret value, got: %v", err)
			}
		})
	}
}

// TestTransportConfig_PairingSecretRoundTrips is the plumbing test:
// pairing_secret parses from YAML into TransportConfig.PairingSecret
// unchanged, and flows through to what transport_bootstrap.go would pass
// into transport.Config (verified at the config-struct level; the actual
// transport.New call is arx-core's own integration surface, not retested
// here).
func TestTransportConfig_PairingSecretRoundTrips(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  peers:
    - host: node-b.internal:4097
  pairing_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Transport.PairingSecret != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("Transport.PairingSecret = %q, want %q", cfg.Transport.PairingSecret, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	}
}

func TestValidateConfig_Transport_PeerMissingHost(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  peers:
    - host: ""
  pairing_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "transport.peers[0].host") {
		t.Errorf("want error about transport.peers[0].host, got: %v", err)
	}
}

func TestValidateConfig_TransportWiring_QueueWithoutTransportEnabled(t *testing.T) {
	// outputs[].queue.type=transport requires transport.enabled: true.
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: sentinel-threat
    name: edge-raw
    queue:
      type: transport
      mode: send
      peer: node-b.internal:4097
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "transport.enabled") {
		t.Errorf("want error about transport.enabled, got: %v", err)
	}
}

func TestValidateConfig_TransportWiring_UnknownPeer(t *testing.T) {
	// outputs[].queue.peer must match one of transport.peers[].host.
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  peers:
    - host: node-b.internal:4097
  pairing_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
outputs:
  - type: sentinel-threat
    name: edge-raw
    queue:
      type: transport
      mode: send
      peer: node-c.internal:4097
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "does not match any transport.peers") {
		t.Errorf("want error about unknown peer, got: %v", err)
	}
}

func TestValidateConfig_TransportWiring_RecvModeNoPeerOK(t *testing.T) {
	// mode=recv does not require a peer (no outbound target).
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
transport:
  enabled: true
  identity: /etc/arx-core/node.key
  known_nodes: /etc/arx-core/known-nodes
  listen: "0.0.0.0:4097"
  pairing_secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
inputs:
  - type: sentinel
    addr: ncs://edge-raw
    queue:
      type: transport
      mode: recv
`)
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("LoadConfig with mode=recv, no peer: %v, want nil", err)
	}
}

func TestValidateConfig_TransportWiring_ExecutorSourceQueue(t *testing.T) {
	// executors[].sources[].queue is also covered by the wiring check.
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
executors:
  - name: cf-block
    type: cloudflare
    sources:
      - name: edge-raw
        queue:
          type: transport
          mode: send
          peer: node-b.internal:4097
    config: {}
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "transport.enabled") {
		t.Errorf("want error about transport.enabled (executor source queue), got: %v", err)
	}
}

// ++++++++++++++++++++++++++ Flow 097: validateSinks for new SIEM sink types +++++++++++++++++
//   Required-field sanity checks for type=loki / type=splunk / type=datadog
//   (Flow 097 Decision 9). Mirrors the existing type=file/Path pattern:
//   validateSinks rejects the config at LoadConfig time so the operator
//   never gets an empty payload to arx-core's sink.New.

// TestValidateConfig_Sinks_Loki_MissingURL verifies that a type=loki sink
// without loki_url is rejected with a message naming the YAML key.
func TestValidateConfig_Sinks_Loki_MissingURL(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: loki
    loki_labels:
      job: arxsentinel
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "loki_url") {
		t.Errorf("want error mentioning loki_url, got: %v", err)
	}
}

// TestValidateConfig_Sinks_Loki_MissingLabels verifies that a type=loki sink
// without loki_labels (absent or empty) is rejected — Loki rejects streams
// with zero labels, so the fail-fast must happen here, not at runtime.
func TestValidateConfig_Sinks_Loki_MissingLabels(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: loki
    loki_url: "https://loki.example.com:3100"
    loki_labels: {}
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "loki_labels") {
		t.Errorf("want error mentioning loki_labels, got: %v", err)
	}
}

// TestValidateConfig_Sinks_Loki_Valid verifies that a type=loki sink with
// both required fields present loads without error.
func TestValidateConfig_Sinks_Loki_Valid(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: loki
    loki_url: "https://loki.example.com:3100"
    loki_labels:
      job: arxsentinel
`)
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("LoadConfig with valid loki sink: %v, want nil", err)
	}
}

// TestValidateConfig_Sinks_Splunk_MissingURL verifies splunk_url is required.
func TestValidateConfig_Sinks_Splunk_MissingURL(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: splunk
    splunk_token: "abcd-1234"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "splunk_url") {
		t.Errorf("want error mentioning splunk_url, got: %v", err)
	}
}

// TestValidateConfig_Sinks_Splunk_MissingToken verifies splunk_token is required.
func TestValidateConfig_Sinks_Splunk_MissingToken(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: splunk
    splunk_url: "https://splunk.example.com:8088"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "splunk_token") {
		t.Errorf("want error mentioning splunk_token, got: %v", err)
	}
}

// TestValidateConfig_Sinks_Splunk_Valid verifies a type=splunk sink with
// both required fields present loads without error.
func TestValidateConfig_Sinks_Splunk_Valid(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: splunk
    splunk_url: "https://splunk.example.com:8088"
    splunk_token: "abcd-1234"
`)
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("LoadConfig with valid splunk sink: %v, want nil", err)
	}
}

// TestValidateConfig_Sinks_Datadog_MissingURL verifies datadog_url is required.
func TestValidateConfig_Sinks_Datadog_MissingURL(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: datadog
    datadog_api_key: "0000000000000000000000000000abcd"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "datadog_url") {
		t.Errorf("want error mentioning datadog_url, got: %v", err)
	}
}

// TestValidateConfig_Sinks_Datadog_MissingAPIKey verifies datadog_api_key is required.
func TestValidateConfig_Sinks_Datadog_MissingAPIKey(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: datadog
    datadog_url: "https://http-intake.logs.datadoghq.com"
`)
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "datadog_api_key") {
		t.Errorf("want error mentioning datadog_api_key, got: %v", err)
	}
}

// TestValidateConfig_Sinks_Datadog_Valid verifies a type=datadog sink with
// both required fields present loads without error.
func TestValidateConfig_Sinks_Datadog_Valid(t *testing.T) {
	path := writeTempYAML(t, `
general:
  log_file: /var/log/nginx/access.log
outputs:
  - type: datadog
    datadog_url: "https://http-intake.logs.datadoghq.com"
    datadog_api_key: "0000000000000000000000000000abcd"
`)
	if _, err := LoadConfig(path); err != nil {
		t.Errorf("LoadConfig with valid datadog sink: %v, want nil", err)
	}
}
