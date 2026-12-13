// Package probe reads server vitals straight from /proc and syscalls.
// No cgo, no external dependencies.
package probe

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Root lets tests point the probes at a fake /proc and /sys tree.
var Root = "/"

func path(p string) string { return filepath.Join(Root, p) }

// CPUTimes is one snapshot of the aggregate "cpu" line in /proc/stat.
type CPUTimes struct {
	Idle, Total uint64
	IOWait      uint64
}

func readCPU() (CPUTimes, error) {
	f, err := os.Open(path("proc/stat"))
	if err != nil {
		return CPUTimes{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var t CPUTimes
		for i, s := range fields[1:] {
			v, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return CPUTimes{}, err
			}
			// guest and guest_nice are already counted in user/nice
			if i >= 8 {
				break
			}
			t.Total += v
			switch i {
			case 3:
				t.Idle += v
			case 4:
				t.Idle += v
				t.IOWait = v
			}
		}
		return t, nil
	}
	return CPUTimes{}, fmt.Errorf("no cpu line in /proc/stat")
}

// CPU samples /proc/stat twice and returns busy and iowait percent.
func CPU(window time.Duration) (busy, iowait float64, err error) {
	a, err := readCPU()
	if err != nil {
		return 0, 0, err
	}
	time.Sleep(window)
	b, err := readCPU()
	if err != nil {
		return 0, 0, err
	}
	dt := float64(b.Total - a.Total)
	if dt <= 0 {
		return 0, 0, nil
	}
	busy = 100 * (dt - float64(b.Idle-a.Idle)) / dt
	iowait = 100 * float64(b.IOWait-a.IOWait) / dt
	return busy, iowait, nil
}

// Load returns the 1, 5 and 15 minute load averages and the CPU count.
func Load() (l1, l5, l15 float64, cpus int, err error) {
	b, err := os.ReadFile(path("proc/loadavg"))
	if err != nil {
		return
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		err = fmt.Errorf("short /proc/loadavg")
		return
	}
	l1, _ = strconv.ParseFloat(f[0], 64)
	l5, _ = strconv.ParseFloat(f[1], 64)
	l15, _ = strconv.ParseFloat(f[2], 64)
	cpus, err = cpuCount()
	return
}

func cpuCount() (int, error) {
	f, err := os.Open(path("proc/stat"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "cpu") && len(l) > 3 && l[3] >= '0' && l[3] <= '9' {
			n++
		}
	}
	if n == 0 {
		n = 1
	}
	return n, nil
}

// MemInfo holds the /proc/meminfo fields nabiz cares about, in bytes.
type MemInfo struct {
	Total, Available, SwapTotal, SwapFree uint64
}

func Memory() (MemInfo, error) {
	f, err := os.Open(path("proc/meminfo"))
	if err != nil {
		return MemInfo{}, err
	}
	defer f.Close()
	var m MemInfo
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		v *= 1024 // kB
		switch f[0] {
		case "MemTotal:":
			m.Total = v
		case "MemAvailable:":
			m.Available = v
		case "SwapTotal:":
			m.SwapTotal = v
		case "SwapFree:":
			m.SwapFree = v
		}
	}
	if m.Total == 0 {
		return m, fmt.Errorf("MemTotal missing from /proc/meminfo")
	}
	return m, sc.Err()
}

// Mount is one real filesystem from /proc/mounts.
type Mount struct {
	Device, Point, FSType string
}

var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "tmpfs": true,
	"cgroup": true, "cgroup2": true, "pstore": true, "bpf": true, "tracefs": true,
	"debugfs": true, "securityfs": true, "mqueue": true, "hugetlbfs": true,
	"configfs": true, "fusectl": true, "autofs": true, "binfmt_misc": true,
	"overlay": true, "squashfs": true, "nsfs": true, "ramfs": true, "rpc_pipefs": true,
	"efivarfs": true, "selinuxfs": true, "fuse.lxcfs": true, "fuse.portal": true,
}

func Mounts() ([]Mount, error) {
	f, err := os.Open(path("proc/mounts"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []Mount
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || pseudoFS[f[2]] || seen[f[1]] {
			continue
		}
		seen[f[1]] = true
		out = append(out, Mount{Device: f[0], Point: unescape(f[1]), FSType: f[2]})
	}
	return out, sc.Err()
}

// /proc/mounts escapes spaces and friends as octal.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// DiskUsage returns used percent for space and inodes on a mount point.
func DiskUsage(point string) (spacePct, inodePct float64, err error) {
	var st syscall.Statfs_t
	if err = syscall.Statfs(point, &st); err != nil {
		return
	}
	total := float64(st.Blocks) * float64(st.Bsize)
	avail := float64(st.Bavail) * float64(st.Bsize)
	free := float64(st.Bfree) * float64(st.Bsize)
	// Same math as df: used / (used + available to non-root)
	used := total - free
	if used+avail > 0 {
		spacePct = 100 * used / (used + avail)
	}
	if st.Files > 0 {
		inodePct = 100 * float64(st.Files-st.Ffree) / float64(st.Files)
	}
	return
}

// Temp is one hardware temperature sensor reading in °C.
type Temp struct {
	Name    string
	Celsius float64
}

// Temperatures reads thermal zones and hwmon sensors. Missing sensors
// (VMs, containers) just return an empty list.
func Temperatures() []Temp {
	var out []Temp
	zones, _ := filepath.Glob(path("sys/class/thermal/thermal_zone*"))
	for _, z := range zones {
		if c, ok := readMilli(filepath.Join(z, "temp")); ok {
			name := readTrim(filepath.Join(z, "type"))
			if name == "" {
				name = filepath.Base(z)
			}
			out = append(out, Temp{Name: name, Celsius: c})
		}
	}
	inputs, _ := filepath.Glob(path("sys/class/hwmon/hwmon*/temp*_input"))
	for _, in := range inputs {
		c, ok := readMilli(in)
		if !ok {
			continue
		}
		dir := filepath.Dir(in)
		chip := readTrim(filepath.Join(dir, "name"))
		label := readTrim(strings.TrimSuffix(in, "_input") + "_label")
		if label == "" {
			label = strings.TrimSuffix(filepath.Base(in), "_input")
		}
		out = append(out, Temp{Name: chip + "/" + label, Celsius: c})
	}
	return out
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readMilli(p string) (float64, bool) {
	v, err := strconv.ParseFloat(readTrim(p), 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v / 1000, true
}

// Uptime returns time since boot.
func Uptime() (time.Duration, error) {
	f := strings.Fields(readTrim(path("proc/uptime")))
	if len(f) == 0 {
		return 0, fmt.Errorf("cannot read /proc/uptime")
	}
	s, err := strconv.ParseFloat(f[0], 64)
	return time.Duration(s * float64(time.Second)), err
}

// FileHandles returns allocated and max open file handles.
func FileHandles() (used, max uint64, err error) {
	f := strings.Fields(readTrim(path("proc/sys/fs/file-nr")))
	if len(f) < 3 {
		return 0, 0, fmt.Errorf("cannot read /proc/sys/fs/file-nr")
	}
	used, _ = strconv.ParseUint(f[0], 10, 64)
	max, err = strconv.ParseUint(f[2], 10, 64)
	return
}

// Iface is one network interface's link state and error counters.
type Iface struct {
	Name           string
	OperState      string
	RxErrs, TxErrs uint64
	RxDrop, TxDrop uint64
}

// Interfaces lists non-loopback, non-virtual interfaces from /proc/net/dev.
func Interfaces() ([]Iface, error) {
	f, err := os.Open(path("proc/net/dev"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Iface
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if name == "lo" || isVirtual(name) {
			continue
		}
		v := strings.Fields(line[i+1:])
		if len(v) < 12 {
			continue
		}
		n := func(k int) uint64 { x, _ := strconv.ParseUint(v[k], 10, 64); return x }
		out = append(out, Iface{
			Name:      name,
			OperState: readTrim(path("sys/class/net/" + name + "/operstate")),
			RxErrs:    n(2), RxDrop: n(3),
			TxErrs: n(10), TxDrop: n(11),
		})
	}
	return out, sc.Err()
}

func isVirtual(name string) bool {
	for _, p := range []string{"veth", "docker", "br-", "virbr", "cni", "flannel", "cali", "tun", "tap", "wg", "dummy", "ifb"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
