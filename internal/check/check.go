// Package check turns probe readings into OK / WARN / CRIT results.
package check

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mhmtkcn/nabiz/internal/probe"
)

type Status int

const (
	OK Status = iota
	Warn
	Crit
	Unknown
)

func (s Status) String() string {
	return [...]string{"OK", "WARN", "CRIT", "UNKNOWN"}[s]
}

func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Result is the outcome of one check.
type Result struct {
	Name    string  `json:"name"`
	Status  Status  `json:"status"`
	Value   float64 `json:"value"`
	Unit    string  `json:"unit,omitempty"`
	Message string  `json:"message"`
}

// Report is a full health run.
type Report struct {
	Host    string    `json:"host"`
	Time    time.Time `json:"time"`
	Status  Status    `json:"status"`
	Results []Result  `json:"checks"`
}

// Limit is a warn/crit pair. A zero Crit disables the check.
type Limit struct{ Warn, Crit float64 }

func (l Limit) grade(v float64) Status {
	switch {
	case l.Crit > 0 && v >= l.Crit:
		return Crit
	case l.Warn > 0 && v >= l.Warn:
		return Warn
	}
	return OK
}

// Config holds every threshold. Defaults are deliberately conservative.
type Config struct {
	CPUWindow   time.Duration
	CPU         Limit // busy %
	IOWait      Limit // %
	Load        Limit // 5-min load per CPU core
	Memory      Limit // used % (MemTotal - MemAvailable)
	Swap        Limit // used %
	Disk        Limit // used %
	Inodes      Limit // used %
	Temp        Limit // °C
	FileHandles Limit // used %
	MinUptime   time.Duration
	SkipMounts  []string
}

func Defaults() Config {
	return Config{
		CPUWindow:   time.Second,
		CPU:         Limit{85, 95},
		IOWait:      Limit{20, 40},
		Load:        Limit{1.5, 3},
		Memory:      Limit{85, 95},
		Swap:        Limit{50, 80},
		Disk:        Limit{80, 90},
		Inodes:      Limit{80, 90},
		Temp:        Limit{80, 90},
		FileHandles: Limit{80, 90},
		MinUptime:   10 * time.Minute,
	}
}

// Run executes all checks and returns a report. A probe that fails becomes
// an UNKNOWN result instead of aborting the run.
func Run(c Config, host string) Report {
	r := Report{Host: host, Time: time.Now().UTC()}
	add := func(res ...Result) { r.Results = append(r.Results, res...) }

	if busy, iow, err := probe.CPU(c.CPUWindow); err != nil {
		add(unknown("cpu", err), unknown("iowait", err))
	} else {
		add(pct("cpu", busy, c.CPU, "busy"), pct("iowait", iow, c.IOWait, "waiting on I/O"))
	}

	if l1, l5, l15, n, err := probe.Load(); err != nil {
		add(unknown("load", err))
	} else {
		per := l5 / float64(n)
		add(Result{Name: "load", Status: c.Load.grade(per), Value: round(per), Unit: "per-core",
			Message: fmt.Sprintf("%.2f %.2f %.2f on %d cores (%.2f per core, 5m)", l1, l5, l15, n, per)})
	}

	if m, err := probe.Memory(); err != nil {
		add(unknown("memory", err))
	} else {
		used := 100 * float64(m.Total-m.Available) / float64(m.Total)
		add(Result{Name: "memory", Status: c.Memory.grade(used), Value: round(used), Unit: "%",
			Message: fmt.Sprintf("%.1f%% used, %s of %s available", used, human(m.Available), human(m.Total))})
		if m.SwapTotal > 0 {
			sw := 100 * float64(m.SwapTotal-m.SwapFree) / float64(m.SwapTotal)
			add(Result{Name: "swap", Status: c.Swap.grade(sw), Value: round(sw), Unit: "%",
				Message: fmt.Sprintf("%.1f%% of %s used", sw, human(m.SwapTotal))})
		}
	}

	if mounts, err := probe.Mounts(); err != nil {
		add(unknown("disk", err))
	} else {
		for _, m := range mounts {
			if skip(m.Point, c.SkipMounts) {
				continue
			}
			sp, ip, err := probe.DiskUsage(m.Point)
			if err != nil {
				add(unknown("disk:"+m.Point, err))
				continue
			}
			add(Result{Name: "disk:" + m.Point, Status: c.Disk.grade(sp), Value: round(sp), Unit: "%",
				Message: fmt.Sprintf("%.1f%% space used (%s)", sp, m.FSType)})
			if ip > 0 {
				add(Result{Name: "inodes:" + m.Point, Status: c.Inodes.grade(ip), Value: round(ip), Unit: "%",
					Message: fmt.Sprintf("%.1f%% inodes used", ip)})
			}
		}
	}

	temps := probe.Temperatures()
	sort.Slice(temps, func(i, j int) bool { return temps[i].Celsius > temps[j].Celsius })
	if len(temps) > 0 {
		hot := temps[0]
		add(Result{Name: "temperature", Status: c.Temp.grade(hot.Celsius), Value: round(hot.Celsius), Unit: "C",
			Message: fmt.Sprintf("hottest sensor %s at %.1f°C (%d sensors)", hot.Name, hot.Celsius, len(temps))})
	}

	if used, max, err := probe.FileHandles(); err == nil && max > 0 {
		p := 100 * float64(used) / float64(max)
		add(Result{Name: "filehandles", Status: c.FileHandles.grade(p), Value: round(p), Unit: "%",
			Message: fmt.Sprintf("%d of %d open", used, max)})
	}

	if ifs, err := probe.Interfaces(); err == nil {
		for _, i := range ifs {
			st, msg := OK, "up"
			if i.OperState == "down" {
				st, msg = Warn, "link down"
			}
			errs := i.RxErrs + i.TxErrs
			if errs > 0 {
				msg += fmt.Sprintf(", %d errors / %d drops since boot", errs, i.RxDrop+i.TxDrop)
			}
			add(Result{Name: "net:" + i.Name, Status: st, Value: float64(errs), Unit: "errors", Message: msg})
		}
	}

	if up, err := probe.Uptime(); err == nil {
		st := OK
		if c.MinUptime > 0 && up < c.MinUptime {
			st = Warn
		}
		add(Result{Name: "uptime", Status: st, Value: up.Seconds(), Unit: "s",
			Message: "up " + up.Truncate(time.Minute).String()})
	}

	for _, res := range r.Results {
		if res.Status > r.Status && res.Status != Unknown {
			r.Status = res.Status
		}
	}
	// Unknown only wins if nothing worse is known.
	if r.Status == OK {
		for _, res := range r.Results {
			if res.Status == Unknown {
				r.Status = Unknown
				break
			}
		}
	}
	return r
}

func pct(name string, v float64, l Limit, what string) Result {
	return Result{Name: name, Status: l.grade(v), Value: round(v), Unit: "%",
		Message: fmt.Sprintf("%.1f%% %s", v, what)}
}

func unknown(name string, err error) Result {
	return Result{Name: name, Status: Unknown, Message: err.Error()}
}

func skip(point string, list []string) bool {
	for _, s := range list {
		if point == s || (strings.HasSuffix(s, "*") && strings.HasPrefix(point, strings.TrimSuffix(s, "*"))) {
			return true
		}
	}
	return false
}

func round(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

func human(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
