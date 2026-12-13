//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

var errPQRequired = errors.New("webhook blocked: hybrid post-quantum key exchange required")

func validPQMode(mode string) bool {
	return mode == "preferred" || mode == "strict" || mode == "compatible"
}

func isHybrid(group tls.CurveID) bool {
	switch group {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// Every connection is verified against the system trust store and hostname.
// No session cache: policy and diagnostics always reflect a fresh handshake.
func pqTLSConfig(mode string, observe func(tls.ConnectionState)) *tls.Config {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	if mode != "strict" {
		groups = append(groups, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       groups,
		SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.Version != tls.VersionTLS13 || len(s.VerifiedChains) == 0 {
				return errors.New("verified TLS 1.3 required")
			}
			if mode == "strict" && !isHybrid(s.CurveID) {
				return errPQRequired
			}
			if observe != nil {
				observe(s)
			}
			return nil
		},
	}
}

// Direct TLS avoids ambient proxy settings and keeps diagnostics identical
// to delivery. Log classical fallback on transition, never endpoint secrets.
func pqHTTPClient(mode string) *http.Client {return pqHTTPClientObserved(mode,nil)}
func pqHTTPClientObserved(mode string,observe func(string)) *http.Client {
	var mu sync.Mutex
	last := ""
	cfg := pqTLSConfig(mode, func(s tls.ConnectionState) {
		if mode != "preferred" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		status := "classical"
		if isHybrid(s.CurveID) {
			status = "hybrid"
		} else if s.CurveID == 0 {
			status = "unknown"
		}
		if status == last {
			return
		}
		if status != "hybrid" {
			log.Printf("NABIZ PQ WARNING: %s key exchange (%s); webhook allowed by preferred mode", status, s.CurveID.String())
		} else if last != "" {
			log.Printf("NABIZ PQ RECOVERED: hybrid key exchange (%s)", s.CurveID.String())
		}
		if observe!=nil && (status!="hybrid"||last!=""){observe(status)}
		last = status
	})
	transport := &http.Transport{
		TLSClientConfig:        cfg,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		IdleConnTimeout:        60 * time.Second,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type PQReport struct {
	Mode                string   `json:"mode"`
	Status              string   `json:"status"`
	TLSVersion          string   `json:"tls_version,omitempty"`
	KeyExchange         string   `json:"key_exchange,omitempty"`
	Hybrid              bool     `json:"hybrid"`
	CertificateVerified bool     `json:"certificate_verified"`
	LeafPublicKey       string   `json:"leaf_public_key,omitempty"`
	ChainSignatures     []string `json:"verified_chain_signatures,omitempty"`
	Note                string   `json:"note"`
}

// Probe only the configured host/port; no HTTP request or webhook secret sent.
func probePQ(ctx context.Context, rawURL, mode string, cfg *tls.Config) (PQReport, int) {
	r := PQReport{Mode: mode, Status: "unknown", Note: "No verified handshake; endpoint capability unknown."}
	if rawURL == "" {
		r.Status = "not_configured"
		r.Note = "Selected endpoint is not configured; no endpoint tested."
		return r, 1
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		r.Status = "invalid_config"
		r.Note = "Invalid TLS endpoint configuration."
		return r, 1
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	cfg = cfg.Clone()
	cfg.ServerName = u.Hostname()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return r, 2
	}
	defer conn.Close()
	s := conn.(*tls.Conn).ConnectionState()
	r.TLSVersion = tls.VersionName(s.Version)
	r.KeyExchange = s.CurveID.String()
	r.Hybrid = isHybrid(s.CurveID)
	r.CertificateVerified = len(s.VerifiedChains) > 0
	if len(s.PeerCertificates) > 0 {
		r.LeafPublicKey = s.PeerCertificates[0].PublicKeyAlgorithm.String()
	}
	if len(s.VerifiedChains) > 0 {
		for _, cert := range s.VerifiedChains[0] {
			r.ChainSignatures = append(r.ChainSignatures, cert.SignatureAlgorithm.String())
		}
	}
	r.Note = "Certificate algorithms are reported separately; hybrid key exchange does not establish fully quantum-resistant authentication. No application message sent."
	if r.Hybrid {
		r.Status = "hybrid"
		return r, 0
	}
	if s.CurveID == 0 {
		r.Status = "unknown"
	} else {
		r.Status = "classical"
	}
	return r, 2
}

func runPQ(ctx context.Context, mode string, asJSON bool) int {
 return runPQURL(ctx,mode,asJSON,os.Getenv("NABIZ_WEBHOOK_URL"))
}
func runPQURL(ctx context.Context,mode string,asJSON bool,raw string)int{
	r, code := probePQ(ctx, raw, mode, pqTLSConfig(mode, nil))
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return 1
		}
	} else {
		fmt.Printf("NABIZ PQ | mode: %s | status: %s\nTLS: %s | key exchange: %s | verified certificate: %t\nLeaf key: %s | chain signatures: %v\n%s\n", r.Mode, r.Status, r.TLSVersion, r.KeyExchange, r.CertificateVerified, r.LeafPublicKey, r.ChainSignatures, r.Note)
	}
	return code
}
