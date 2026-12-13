// nabiz takes a server's pulse: CPU, memory, disk, load, temperature,
// network links and more. Run it once for a check, or as a small daemon
// that serves /health and /metrics.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mhmtkcn/nabiz/internal/check"
)

var version = "0.1.0"

func main() {
	cfg := check.Defaults()
	var (
		jsonOut  = flag.Bool("json", false, "print the report as JSON")
		quiet    = flag.Bool("q", false, "only print problems (one-shot mode)")
		listen   = flag.String("listen", "", "serve /health and /metrics on this address, e.g. 127.0.0.1:9711")
		interval = flag.Duration("interval", 15*time.Second, "how often the daemon re-checks")
		certFile = flag.String("tls-cert", "", "TLS certificate (daemon mode)")
		keyFile  = flag.String("tls-key", "", "TLS private key (daemon mode)")
		skip     = flag.String("skip-mounts", "", "comma-separated mount points to ignore; trailing * matches a prefix")
		showVer  = flag.Bool("version", false, "print version and exit")
	)
	limit(&cfg.CPU, "cpu", "CPU busy %")
	limit(&cfg.IOWait, "iowait", "I/O wait %")
	limit(&cfg.Load, "load", "5-minute load per core")
	limit(&cfg.Memory, "mem", "memory used %")
	limit(&cfg.Swap, "swap", "swap used %")
	limit(&cfg.Disk, "disk", "disk space used %")
	limit(&cfg.Inodes, "inodes", "inodes used %")
	limit(&cfg.Temp, "temp", "hottest sensor °C")
	limit(&cfg.FileHandles, "fd", "open file handles %")
	flag.DurationVar(&cfg.CPUWindow, "cpu-window", cfg.CPUWindow, "CPU sampling window")
	flag.DurationVar(&cfg.MinUptime, "min-uptime", cfg.MinUptime, "warn if uptime is below this (catches surprise reboots); 0 disables")
	flag.Parse()

	if *showVer {
		fmt.Println("nabiz", version)
		return
	}
	if *skip != "" {
		cfg.SkipMounts = strings.Split(*skip, ",")
	}
	host, _ := os.Hostname()

	if *listen == "" {
		r := check.Run(cfg, host)
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(r)
		} else {
			printText(r, *quiet)
		}
		os.Exit(int(r.Status)) // 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN — Nagios/Icinga compatible
	}

	serve(cfg, host, *listen, *interval, *certFile, *keyFile)
}

// limit registers -<name>-warn and -<name>-crit flags.
func limit(l *check.Limit, name, what string) {
	flag.Float64Var(&l.Warn, name+"-warn", l.Warn, "warn when "+what+" reaches this")
	flag.Float64Var(&l.Crit, name+"-crit", l.Crit, "critical when "+what+" reaches this (0 disables)")
}

func printText(r check.Report, quiet bool) {
	fmt.Printf("nabiz %s — %s\n", r.Host, r.Status)
	for _, c := range r.Results {
		if quiet && c.Status == check.OK {
			continue
		}
		fmt.Printf("  %-7s %-26s %s\n", c.Status, c.Name, c.Message)
	}
}

type daemon struct {
	mu   sync.RWMutex
	last check.Report
}

func serve(cfg check.Config, host, addr string, every time.Duration, cert, key string) {
	d := &daemon{last: check.Run(cfg, host)}
	// Checks run on a timer, never per request, so hammering the
	// endpoint can't turn nabiz itself into a CPU problem.
	go func() {
		for range time.Tick(every) {
			r := check.Run(cfg, host)
			d.mu.Lock()
			d.last = r
			d.mu.Unlock()
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", d.health)
	mux.HandleFunc("GET /metrics", d.metrics)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintln(w, "nabiz", version, "— /health (JSON) · /metrics (Prometheus)")
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Hybrid post-quantum key exchange first, classical fallback.
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		},
	}
	log.Printf("nabiz %s listening on %s, checking every %s", version, addr, every)
	var err error
	if cert != "" && key != "" {
		err = srv.ListenAndServeTLS(cert, key)
	} else {
		err = srv.ListenAndServe()
	}
	log.Fatal(err)
}

func (d *daemon) snapshot() check.Report {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.last
}

func (d *daemon) health(w http.ResponseWriter, _ *http.Request) {
	r := d.snapshot()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Status == check.Crit {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	json.NewEncoder(w).Encode(r)
}

func (d *daemon) metrics(w http.ResponseWriter, _ *http.Request) {
	r := d.snapshot()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintln(w, "# HELP nabiz_status Overall status: 0 ok, 1 warn, 2 crit, 3 unknown.")
	fmt.Fprintln(w, "# TYPE nabiz_status gauge")
	fmt.Fprintf(w, "nabiz_status %d\n", r.Status)
	fmt.Fprintln(w, "# HELP nabiz_check_value Measured value of each check.")
	fmt.Fprintln(w, "# TYPE nabiz_check_value gauge")
	for _, c := range r.Results {
		fmt.Fprintf(w, "nabiz_check_value{check=%q,unit=%q} %g\n", c.Name, c.Unit, c.Value)
	}
	fmt.Fprintln(w, "# HELP nabiz_check_status Status of each check: 0 ok, 1 warn, 2 crit, 3 unknown.")
	fmt.Fprintln(w, "# TYPE nabiz_check_status gauge")
	for _, c := range r.Results {
		fmt.Fprintf(w, "nabiz_check_status{check=%q} %d\n", c.Name, c.Status)
	}
	fmt.Fprintf(w, "nabiz_last_check_timestamp_seconds %d\n", r.Time.Unix())
}
