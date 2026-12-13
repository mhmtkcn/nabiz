//go:build linux

// NABIZ is a local, read-only-by-default Linux health watchdog.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "0.4.0-dev"

type Config struct {
	IntervalSeconds int                `json:"interval_seconds"`
	Warning         float64            `json:"warning_percent"`
	Critical        float64            `json:"critical_percent"`
	Recovery        float64            `json:"recovery_percent"`
	WarningSamples  int                `json:"warning_samples"`
	ReminderSeconds int                `json:"reminder_seconds"`
	Disks           []string           `json:"disks"`
	Interfaces      map[string]float64 `json:"interfaces_mbps"`
	Services        []string           `json:"services"`
	WebhookFormat   string             `json:"webhook_format"`
	JournalCleanup  bool               `json:"journal_cleanup"`
	PQMode          string             `json:"pq_mode"`
	StateDir string `json:"state_dir"`
	ForecastHours int `json:"forecast_hours"`
	RequiredMounts []string `json:"require_mounts"`
	CleanupDryRun bool `json:"cleanup_dry_run"`
	HeartbeatSeconds int `json:"heartbeat_seconds"`
	HardwareSeconds int `json:"hardware_seconds"`
	SmartDevices []string `json:"smart_devices"`
	Thermal bool `json:"thermal"`
	ECC bool `json:"ecc"`
	GPU bool `json:"gpu"`
	GrowthDirs []string `json:"growth_dirs"`
	GrowthMiBHour float64 `json:"growth_mib_hour"`
	PrometheusFile string `json:"prometheus_file"`
	NotificationRoutes map[string][]string `json:"notification_routes"`
}

func defaults() Config {
	return Config{IntervalSeconds:60, Warning:80, Critical:95, Recovery:75, WarningSamples:3, ReminderSeconds:3600, Disks:[]string{"/"}, Interfaces:map[string]float64{}, WebhookFormat:"slack", PQMode:"preferred", ForecastHours:24, CleanupDryRun:true, HeartbeatSeconds:60, HardwareSeconds:300, GrowthMiBHour:1024}
}
func loadConfig(path string) (Config, error) {
	c := defaults()
	if path != "" {
		f, e := os.Open(path)
		if e != nil {
			return c, e
		}
		defer f.Close()
		d := json.NewDecoder(io.LimitReader(f, 1<<20))
		d.DisallowUnknownFields()
		if e = d.Decode(&c); e != nil {
			return c, e
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			return c, errors.New("unexpected content after config")
		}
	}
	if c.IntervalSeconds < 5 || c.IntervalSeconds > 3600 || c.WarningSamples < 1 || c.WarningSamples > 100 || c.ReminderSeconds < 60 || c.ReminderSeconds > 604800 || !(0 <= c.Recovery && c.Recovery < c.Warning && c.Warning < c.Critical && c.Critical <= 100) {
		return c, errors.New("invalid thresholds, interval, sample count or reminder")
	}
	if c.WebhookFormat != "slack" && c.WebhookFormat != "json" {
		return c, errors.New("webhook_format must be slack or json")
	}
	if !validPQMode(c.PQMode) {
		return c, errors.New("pq_mode must be preferred, strict or compatible")
	}
	seen := map[string]bool{}
	for _, p := range c.Disks {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || seen[p] {
			return c, errors.New("disk paths must be unique absolute clean paths")
		}
		seen[p] = true
	}
	if c.ForecastHours < 0 || c.ForecastHours > 168 {return c, errors.New("forecast_hours must be 0 through 168")}
	if c.StateDir != "" && (!filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir)!=c.StateDir) {return c,errors.New("invalid state_dir")}
	for _,p:=range c.RequiredMounts {if !seen[p]{return c,errors.New("require_mounts must be included in disks")}}
	for n, v := range c.Interfaces {
		if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\\x00\n\r") || v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return c, errors.New("invalid interface or bandwidth")
		}
	}
	for _, s := range c.Services {
		if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\n\r\x00/*?[]") {
			return c, errors.New("invalid systemd service name")
		}
	}
	if e:=validateExtensions(c);e!=nil{return c,e}
	if e:=validateRoutes(c.NotificationRoutes);e!=nil{return c,e}
	return c, nil
}

type Metric struct {
	Name    string   `json:"name"`
	Percent *float64 `json:"percent,omitempty"`
	Fault   string   `json:"fault,omitempty"`
	Detail  string   `json:"detail,omitempty"`
	Advisory string `json:"advisory,omitempty"`
	AdvisoryDetail string `json:"advisory_detail,omitempty"`
	Value *float64 `json:"value,omitempty"`
	Unit string `json:"unit,omitempty"`
	Kind string `json:"kind,omitempty"`
}

func pct(n string, v float64) Metric { return Metric{Name: n, Percent: &v} }
func fault(n string, e error) Metric { return Metric{Name: n, Fault: e.Error()} }

type cpu struct{ total, idle uint64 }

func cpuRead() (cpu, error) {
	b, e := os.ReadFile("/proc/stat")
	if e != nil {
		return cpu{}, e
	}
	f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])
	if len(f) < 5 || f[0] != "cpu" {
		return cpu{}, errors.New("invalid /proc/stat")
	}
	var x cpu
	for i, s := range f[1:] {
		if i >= 8 {
			break
		}
		v, e := strconv.ParseUint(s, 10, 64)
		if e != nil {
			return x, e
		}
		x.total += v
		if i == 3 || i == 4 {
			x.idle += v
		}
	}
	return x, nil
}
func cpuDelta(a, b cpu) (float64, error) {
	if b.total <= a.total || b.idle < a.idle || b.idle-a.idle > b.total-a.total {
		return 0, errors.New("CPU counters unavailable or reset")
	}
	return 100 * (1 - float64(b.idle-a.idle)/float64(b.total-a.total)), nil
}
func memoryRead() []Metric {
	b, e := os.ReadFile("/proc/meminfo")
	if e != nil {
		return []Metric{fault("memory", e), fault("swap", e)}
	}
	m := map[string]uint64{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			v, e := strconv.ParseUint(f[1], 10, 64)
			if e == nil {
				m[strings.TrimSuffix(f[0], ":")] = v
			}
		}
	}
	out := []Metric{}
	for _, p := range [][3]string{{"memory", "MemTotal", "MemAvailable"}, {"swap", "SwapTotal", "SwapFree"}} {
		t, tok := m[p[1]]
		a, aok := m[p[2]]
		if !tok || !aok || a > t || (t == 0 && p[0] == "memory") {
			out = append(out, fault(p[0], errors.New("invalid memory counters")))
		} else if t == 0 {
			out = append(out, Metric{Name: p[0], Detail: "not configured"})
		} else {
			out = append(out, pct(p[0], 100*(1-float64(a)/float64(t))))
		}
	}
	return out
}
func diskRead(p string) []Metric {
	var s syscall.Statfs_t
	dn, in := "disk:"+p, "inodes:"+p
	if e := syscall.Statfs(p, &s); e != nil {
		return []Metric{fault(dn, e), fault(in, e)}
	}
	out := []Metric{}
	if s.Blocks == 0 || s.Bfree > s.Blocks || s.Bavail > s.Bfree {
		out = append(out, fault(dn, errors.New("invalid filesystem counters")))
	} else {
		used := s.Blocks - s.Bfree
		denom := float64(used) + float64(s.Bavail)
		if denom == 0 {
			out = append(out, pct(dn, 100))
		} else {
			out = append(out, pct(dn, 100*float64(used)/denom))
		}
	}
	if s.Files == 0 {
		out = append(out, Metric{Name: in, Detail: "not reported by filesystem"})
	} else if s.Ffree > s.Files {
		out = append(out, fault(in, errors.New("invalid inode counters")))
	} else {
		out = append(out, pct(in, 100*(1-float64(s.Ffree)/float64(s.Files))))
	}
	return out
}

type netSample struct {
	rx, tx uint64
	at     time.Time
}

func netRead(n string) (netSample, error) {
	read := func(k string) (uint64, error) {
		b, e := os.ReadFile(filepath.Join("/sys/class/net", n, "statistics", k))
		if e != nil {
			return 0, e
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	rx, e := read("rx_bytes")
	if e != nil {
		return netSample{}, e
	}
	tx, e := read("tx_bytes")
	return netSample{rx, tx, time.Now()}, e
}
func netDelta(a, b netSample, mbps float64) (float64, float64, error) {
	dt := b.at.Sub(a.at).Seconds()
	if dt <= 0 || b.rx < a.rx || b.tx < a.tx {
		return 0, 0, errors.New("network counters reset or unavailable")
	}
	scale := 800 / (dt * mbps * 1e6)
	return float64(b.rx-a.rx) * scale, float64(b.tx-a.tx) * scale, nil
}
func command(ctx context.Context, name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, e := exec.CommandContext(c, name, args...).CombinedOutput()
	if c.Err() != nil {
		return "", c.Err()
	}
	return strings.TrimSpace(string(b)), e
}

type Sampler struct {
	c     Config
	prev  cpu
	cpuOK bool
	nets  map[string]netSample
	links map[string]linkCounters
}

func (s *Sampler) sample(ctx context.Context) []Metric {
	out := []Metric{}
	cur, e := cpuRead()
	if e != nil {
		s.cpuOK = false
		out = append(out, fault("cpu", e))
	} else {
		if s.cpuOK {
			v, e := cpuDelta(s.prev, cur)
			if e != nil {
				out = append(out, fault("cpu", e))
			} else {
				out = append(out, pct("cpu", v))
			}
		} else {
			out = append(out, Metric{Name: "cpu", Detail: "warming up"})
		}
		s.prev = cur
		s.cpuOK = true
	}
	out = append(out, memoryRead()...)
	out = append(out, pressureMetrics()...)
	for _, p := range s.c.Disks {
		missing:=false
		for _,required:=range s.c.RequiredMounts {
			if p==required {
				ok,e:=mountPresent(p)
				if e!=nil||!ok {missing=true}
			}
		}
		if missing {
			out=append(out,fault("disk:"+p,errors.New("required mount not confirmed")),fault("inodes:"+p,errors.New("required mount not confirmed")))
			continue
		}
		out = append(out, diskRead(p)...)
	}
	keys := make([]string, 0, len(s.c.Interfaces))
	for n := range s.c.Interfaces {
		keys = append(keys, n)
	}
	sort.Strings(keys)
	if s.links==nil{s.links=map[string]linkCounters{}}
	for _, n := range keys {
		counters,e:=readLinkCounters(n)
		if e!=nil {
			delete(s.links,n)
			out=append(out,Metric{Name:"net:"+n+":counters",Detail:"network errors/drops unavailable"})
		}else{
			out=append(out,linkIssues(n,s.links[n],counters)...)
			s.links[n]=counters
		}
		link := "link:" + n
		b, e := os.ReadFile(filepath.Join("/sys/class/net", n, "operstate"))
		if e != nil {
			out = append(out, fault(link, e))
		} else {
			state := strings.TrimSpace(string(b))
			if state == "up" {
				out = append(out, Metric{Name: link, Detail: "up"})
			} else if state == "unknown" {
				out = append(out, Metric{Name: link, Detail: "operstate unknown (common on virtual links)"})
			} else {
				out = append(out, fault(link, fmt.Errorf("operstate %s", state)))
			}
		}
		rx, tx := "rx:"+n, "tx:"+n
		b2, e := netRead(n)
		if e != nil {
			delete(s.nets, n)
			out = append(out, fault(rx, e), fault(tx, e))
			continue
		}
		a, ok := s.nets[n]
		s.nets[n] = b2
		if !ok {
			out = append(out, Metric{Name: rx, Detail: "warming up"}, Metric{Name: tx, Detail: "warming up"})
			continue
		}
		r, t, e := netDelta(a, b2, s.c.Interfaces[n])
		if e != nil {
			out = append(out, fault(rx, e), fault(tx, e))
		} else {
			out = append(out, pct(rx, r), pct(tx, t))
		}
	}
	for _, n := range s.c.Services {
		o, e := command(ctx, "systemctl", "is-active", "--", n)
		name := "service:" + n
		if e != nil || o != "active" {
			out = append(out, fault(name, fmt.Errorf("not confirmed active: %s (%v)", o, e)))
		} else {
			out = append(out, Metric{Name: name, Detail: "active"})
		}
	}
	return out
}

type Event struct {
	Host   string    `json:"host"`
	Level  string    `json:"level"`
	Metric Metric    `json:"metric"`
	At     time.Time `json:"at"`
}
type state struct {
	level   string
	samples int
	last    time.Time
}
type Tracker struct {
	c      Config
	states map[string]state
	host   string
}

func (t *Tracker) observe(m Metric, now time.Time) *Event {
	s := t.states[m.Name]
	if s.level == "" {
		s.level = "OK"
	}
	next := s.level
	switch {
	case m.Fault != "":
		next = "CRITICAL"
		s.samples = 0
	case m.Advisory != "":
		next="WARNING"
		s.samples=0
	case m.Percent == nil:
		if m.Detail == "up" || m.Detail == "active" {
			next = "OK"
			s.samples = 0
		} else {
			s.samples = 0
			t.states[m.Name] = s
			return nil
		}
	case *m.Percent >= t.c.Critical:
		next = "CRITICAL"
		s.samples = 0
	case *m.Percent >= t.c.Warning:
		if s.samples < t.c.WarningSamples {
			s.samples++
		}
		if s.level == "CRITICAL" || s.level == "WARNING" || s.samples >= t.c.WarningSamples {
			next = "WARNING"
		}
	case *m.Percent <= t.c.Recovery:
		next = "OK"
		s.samples = 0
	default:
		s.samples = 0
	}
	level := next
	if next == "OK" && s.level != "OK" {
		level = "RECOVERED"
	}
	changed := next != s.level
	reminder := next != "OK" && now.Sub(s.last) >= time.Duration(t.c.ReminderSeconds)*time.Second
	s.level = next
	if changed || reminder {
		s.last = now
		t.states[m.Name] = s
		return &Event{t.host, level, m, now.UTC()}
	}
	t.states[m.Name] = s
	return nil
}
func (e Event) message() string {
	m := e.Metric
	v := m.Detail
	if m.Percent != nil {
		v = fmt.Sprintf("%.1f%%", *m.Percent)
	}
	if m.Value!=nil{v=fmt.Sprintf("%.2f %s",*m.Value,m.Unit)}
	if m.Advisory!="" {v=m.Advisory}
	if m.AdvisoryDetail!="" {v+="; "+m.AdvisoryDetail}
	if m.Fault != "" {
		v = m.Fault
	}
	return fmt.Sprintf("NABIZ %s | %s | %s | %s", e.Level, e.Host, m.Name, v)
}

type Notifier struct {
	u      string
	format string
	client *http.Client
}

func notifier(format, mode string) (Notifier, error) {
	if !validPQMode(mode) {
		return Notifier{}, errors.New("invalid PQ mode")
	}
	n := Notifier{format: format, client: pqHTTPClient(mode)}
	n.u = os.Getenv("NABIZ_WEBHOOK_URL")
	if n.u != "" {
		u, e := url.Parse(n.u)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return n, errors.New("NABIZ_WEBHOOK_URL must be an HTTPS URL without credentials or fragment")
		}
	}
	return n, nil
}
func (n Notifier) send(ctx context.Context, e Event) error {
	if n.u == "" {
		return nil
	}
	var body any = e
	if n.format == "slack" {
		body = slackPayload(e)
	} else if n.format=="teams" {
		body = teamsPayload(e)
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", n.u, bytes.NewReader(b))
	if err != nil {
		return errors.New("webhook request creation failed")
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(r)
	if err != nil {
		if errors.Is(err, errPQRequired) {
			return errPQRequired
		}
		return errors.New("webhook delivery failed (URL omitted)")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook HTTP status %d", resp.StatusCode)
	}
	return nil
}

func run() int {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: nabiz check|doctor|watch|pq|notify|remediate|version [-config path] [-json]")
		return 1
	}
	mode := os.Args[1]
	if mode=="notify"{return runNotify(os.Args[2:])}
	if mode=="remediate"{
		if len(os.Args)!=2{return 1}
		ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
		return runRemediation(ctx)
	}
	if mode == "version" {
		fmt.Println(version)
		return 0
	}
	if mode != "check" && mode != "doctor" && mode != "watch" && mode != "pq" {
		fmt.Fprintln(os.Stderr, "unknown command")
		return 1
	}
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	path := fs.String("config", "", "JSON config path")
	asJSON := fs.Bool("json", false, "JSON output (check or pq)")
	pqEndpoint:=fs.String("endpoint","webhook","pq endpoint: webhook, slack, teams, heartbeat or smtp")
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 || mode == "watch" && *asJSON {
		return 1
	}
	c, e := loadConfig(*path)
	if e != nil {
		log.Print(e)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if mode == "pq" {
		raw:=os.Getenv("NABIZ_WEBHOOK_URL")
		switch *pqEndpoint{
		case "webhook":if v:=os.Getenv("NABIZ_JSON_URL");v!=""{raw=v}
		case "slack":raw=os.Getenv("NABIZ_SLACK_URL");if raw==""&&c.WebhookFormat=="slack"{raw=os.Getenv("NABIZ_WEBHOOK_URL")}
		case "teams":raw=os.Getenv("NABIZ_TEAMS_URL")
		case "heartbeat":raw=os.Getenv("NABIZ_HEARTBEAT_URL")
		case "smtp":raw="";if addr:=os.Getenv("NABIZ_SMTP_ADDR");addr!=""{raw="https://"+addr}
		default:log.Print("unknown PQ endpoint");return 1
		}
		return runPQURL(ctx,c.PQMode,*asJSON,raw)
	}
	if *pqEndpoint!="webhook"{log.Print("endpoint applies only to pq");return 1}
	s := Sampler{c: c, nets: map[string]netSample{}}
	extra:=Extras{}
	host, e := os.Hostname()
	if e != nil {
		host = "unknown"
	}
	if mode == "check" || mode == "doctor" { // two samples, no changes, no notifications
		s.sample(ctx)
		select {
		case <-ctx.Done():
			return 1
		case <-time.After(time.Second):
		}
		metrics := append(s.sample(ctx),extra.sample(ctx,c)...)
		code := 0
		for _, m := range metrics {
			if m.Fault != "" || m.Advisory!="" || m.Percent != nil && *m.Percent >= c.Warning {
				code = 2
			}
			if !*asJSON {
				fmt.Println((Event{host, "CHECK", m, time.Now()}).message())
			}
		}
		var report any=metrics
		if mode=="doctor" {
			p:=topMemory()
			if *asJSON {report=struct{Metrics []Metric `json:"metrics"`; TopRSS []Process `json:"top_rss"`}{metrics,p}} else {
				fmt.Println("Largest visible process RSS (not proof of causation):")
				for _,v:=range p{fmt.Printf("  PID %d %-16s %d KiB\n",v.PID,v.Name,v.RSSKiB)}
			}
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if enc.Encode(report) != nil {return 1}
		}
		return code
	}
	securityEvents:=make(chan Event,32)
	observeSecurity:=func(name,status string){
		level,kind:="WARNING","pq_downgrade"
		if status=="hybrid"{level,kind="RECOVERED","pq_recovered"}
		ev:=Event{Host:host,Level:level,Metric:Metric{Name:"pq:"+name,Kind:kind,Detail:"verified TLS key exchange: "+status},At:time.Now().UTC()}
		select{case securityEvents<-ev:default:log.Print("security notification buffer full")}
	}
	ds,legacy,e:=destinations(c,observeSecurity);if e!=nil{log.Print(e);return 1}
	heartbeat,e:=newHeartbeat(c.PQMode,c.HeartbeatSeconds);if e!=nil{log.Print(e);return 1}
	if heartbeat!=nil{heartbeat.client=pqHTTPClientObserved(c.PQMode,func(status string){observeSecurity("heartbeat",status)})}
	if len(ds)==0{log.Print("no alert destination configured; alerts are local only")}
	if c.StateDir==""{c.StateDir=os.Getenv("STATE_DIRECTORY")}
	if c.JournalCleanup && !c.CleanupDryRun {
		log.Print("watch cannot perform destructive cleanup; use the separate root remediation timer")
		return 1
	}
	fanout,e:=openFanout(c.StateDir,legacy,ds,c.NotificationRoutes)
	if e!=nil{log.Printf("cannot open state: %v",e);return 1}
	defer fanout.close()
	if c.StateDir==""{log.Print("state is in memory; restart loses undelivered alerts and cooldown")}
	t:=Tracker{c:c,states:map[string]state{},host:host}
	forecast:=Forecast{}
	lastRemediationReport:=time.Time{}
	emit:=fanout.emit
	for {
		metrics:=append(s.sample(ctx),extra.sample(ctx,c)...)
		if c.ForecastHours>0 {
			for _,m:=range metrics{
				if strings.HasPrefix(m.Name,"disk:")||strings.HasPrefix(m.Name,"inodes:"){
					path:=strings.SplitN(m.Name,":",2)[1]
					id:=""
					if m.Fault==""{id=diskIdentity(path)}
					metrics=append(metrics,forecast.observe(m,time.Now(),c.ForecastHours,id))
				}
			}
		}
		for _, m := range metrics {
			ev := t.observe(m, time.Now())
			if ev == nil {continue}
			emit(*ev)
			if c.JournalCleanup && ev.Level=="CRITICAL" && m.Percent!=nil && strings.HasPrefix(m.Name,"disk:") && time.Since(fanout.control.data.LastCleanup)>=time.Hour{
				fanout.control.data.LastCleanup=time.Now()
				detail:="dry run: would evaluate archived systemd journal cleanup; no files changed"

				if e:=fanout.control.save();e!=nil{log.Print("dry-run cooldown persistence failed")}
				emit(Event{host,"REMEDIATION",Metric{Name:m.Name,Detail:detail},time.Now().UTC()})
			}
		}
		if result,ok:=readRemediationResult();ok&&result.At.After(lastRemediationReport){
			lastRemediationReport=result.At
			if result.Attempted||result.Code!=0{
				kind:="remediation_notice"
				if result.Code!=0{kind="remediation_failed"}else if strings.HasPrefix(result.Detail,"archived journal cleanup:"){kind="remediation_succeeded"}
				emit(Event{host,"REMEDIATION",Metric{Name:"journal:helper",Kind:kind,Detail:fmt.Sprintf("helper exit %d: %s",result.Code,result.Detail)},result.At})
			}
		}
		if c.PrometheusFile!=""{
			if e:=writePrometheus(c.PrometheusFile,metrics,time.Now(),c);e!=nil{log.Printf("metrics export failed: %v",e)}
		}
		heartbeat.tick(ctx)
		for draining:=true;draining;{select{case ev:=<-securityEvents:emit(ev);default:draining=false}}
		fanout.flush(ctx)
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(time.Duration(c.IntervalSeconds) * time.Second):
		}
	}
}
func main() { os.Exit(run()) }
