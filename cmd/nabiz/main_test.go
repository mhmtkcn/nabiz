//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTracker(t *testing.T) {
	tr := Tracker{c: defaults(), states: map[string]state{}, host: "test"}
	now := time.Now()
	cases := []struct {
		v     float64
		level string
	}{{80, ""}, {81, ""}, {82, "WARNING"}, {83, ""}, {96, "CRITICAL"}, {97, ""}, {85, "WARNING"}, {78, ""}, {75, "RECOVERED"}, {80, ""}, {70, ""}, {80, ""}}
	for i, c := range cases {
		ev := tr.observe(pct("cpu", c.v), now.Add(time.Duration(i)*time.Second))
		got := ""
		if ev != nil {
			got = ev.Level
		}
		if got != c.level {
			t.Fatalf("step %d: got %q want %q", i, got, c.level)
		}
	}
}
func TestReminderAndFault(t *testing.T) {
	tr := Tracker{c: defaults(), states: map[string]state{}, host: "test"}
	now := time.Now()
	m := Metric{Name: "service:nginx", Fault: "inactive"}
	if e := tr.observe(m, now); e == nil || e.Level != "CRITICAL" {
		t.Fatal(e)
	}
	if tr.observe(m, now.Add(time.Minute)) != nil {
		t.Fatal("duplicate")
	}
	if e := tr.observe(m, now.Add(time.Hour)); e == nil || e.Level != "CRITICAL" {
		t.Fatal("no reminder")
	}
	if e := tr.observe(Metric{Name: m.Name, Detail: "active"}, now.Add(2*time.Hour)); e == nil || e.Level != "RECOVERED" {
		t.Fatal("no recovery")
	}
}
func TestDeltas(t *testing.T) {
	v, e := cpuDelta(cpu{100, 50}, cpu{200, 75})
	if e != nil || v != 75 {
		t.Fatal(v, e)
	}
	if _, e := cpuDelta(cpu{100, 50}, cpu{90, 40}); e == nil {
		t.Fatal("counter reset accepted")
	}
	now := time.Now()
	r, tx, e := netDelta(netSample{0, 0, now}, netSample{1000000, 500000, now.Add(time.Second)}, 10)
	if e != nil || r != 80 || tx != 40 {
		t.Fatal(r, tx, e)
	}
	if _, _, e := netDelta(netSample{1, 2, now}, netSample{0, 3, now.Add(time.Second)}, 10); e == nil {
		t.Fatal("network reset accepted")
	}
}
func TestConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	for _, s := range []string{`{"warning_percent":99}`, `{"disks":["relative"]}`, `{"interfaces_mbps":{"../x":10}}`, `{"services":["--help"]}`, `{"unknown":true}`, `{"pq_mode":"invalid"}`, `{} {}`} {
		if e := os.WriteFile(p, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := loadConfig(p); e == nil {
			t.Fatal("accepted", s)
		}
	}
	if e := os.WriteFile(p, []byte(`{"warning_percent":85}`), 0600); e != nil {
		t.Fatal(e)
	}
	c, e := loadConfig(p)
	if e != nil || c.Warning != 85 || c.JournalCleanup {
		t.Fatal(c, e)
	}
}
func TestWebhook(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&m) != nil || m["text"] == "" {
			t.Error("invalid message")
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	t.Setenv("NABIZ_WEBHOOK_URL", srv.URL)
	n, e := notifier("slack", "preferred")
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	n.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	if e := n.send(context.Background(), Event{Host: "test", Level: "WARNING", Metric: pct("cpu", 85)}); e != nil {
		t.Fatal(e)
	}
	t.Setenv("NABIZ_WEBHOOK_URL", "http://example.com")
	if _, e := notifier("json", "preferred"); e == nil {
		t.Fatal("accepted insecure webhook")
	}
}
