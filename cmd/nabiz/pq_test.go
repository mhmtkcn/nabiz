//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func testEndpoint(t *testing.T, group tls.CurveID, max uint16) (*httptest.Server, *atomic.Int32, *x509.CertPool) {
	t.Helper()
	count := new(atomic.Int32)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: max, CurvePreferences: []tls.CurveID{group}}
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return s, count, roots
}

func TestPQPolicies(t *testing.T) {
	for _, tc := range []struct {
		name, mode      string
		group           tls.CurveID
		max             uint16
		allowed, hybrid bool
	}{
		{"preferred-hybrid", "preferred", tls.X25519MLKEM768, tls.VersionTLS13, true, true},
		{"preferred-classical", "preferred", tls.X25519, tls.VersionTLS13, true, false},
		{"strict-hybrid", "strict", tls.X25519MLKEM768, tls.VersionTLS13, true, true},
		{"strict-p256-hybrid", "strict", tls.SecP256r1MLKEM768, tls.VersionTLS13, true, true},
		{"strict-p384-hybrid", "strict", tls.SecP384r1MLKEM1024, tls.VersionTLS13, true, true},
		{"strict-classical", "strict", tls.X25519, tls.VersionTLS13, false, false},
		{"compatible-classical", "compatible", tls.X25519, tls.VersionTLS13, true, false},
		{"compatible-tls12", "compatible", tls.CurveP256, tls.VersionTLS12, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, count, roots := testEndpoint(t, tc.group, tc.max)
			t.Setenv("NABIZ_WEBHOOK_URL", s.URL+"/secret-token")
			n, err := notifier("json", tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			tr := n.client.Transport.(*http.Transport)
			tr.TLSClientConfig.RootCAs = roots
			defer tr.CloseIdleConnections()
			err = n.send(context.Background(), Event{Host: "test"})
			if (err == nil) != tc.allowed {
				t.Fatalf("delivery result %v, allowed %v", err, tc.allowed)
			}
			wantCount := int32(0)
			if tc.allowed {
				wantCount = 1
			}
			if count.Load() != wantCount {
				t.Fatalf("HTTP payload count %d != %d", count.Load(), wantCount)
			}
			report, code := probePQ(context.Background(), n.u, tc.mode, tr.TLSClientConfig)
			if report.Hybrid != tc.hybrid || (code == 0) != tc.hybrid || report.CertificateVerified != tc.allowed {
				t.Fatalf("unexpected probe %+v code=%d", report, code)
			}
			if count.Load() != wantCount {
				t.Fatal("diagnostic sent HTTP request")
			}
		})
	}
}

func TestPQUntrustedAndMissing(t *testing.T) {
	s, count, _ := testEndpoint(t, tls.X25519MLKEM768, tls.VersionTLS13)
	t.Setenv("NABIZ_WEBHOOK_URL", s.URL+"/secret-token")
	n, e := notifier("json", "strict")
	if e != nil {
		t.Fatal(e)
	}
	n.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()
	if err := n.send(context.Background(), Event{}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if count.Load() != 0 {
		t.Fatal("payload leaked")
	}
	if r, c := probePQ(context.Background(), "", "strict", pqTLSConfig("strict", nil)); c != 1 || r.Status != "not_configured" {
		t.Fatal(r, c)
	}
}

func TestStrictVerifyRejectsClassical(t *testing.T) {
	cfg := pqTLSConfig("strict", nil)
	state := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519, VerifiedChains: [][]*x509.Certificate{{{}}}}
	if err := cfg.VerifyConnection(state); err != errPQRequired {
		t.Fatal(err)
	}
}
