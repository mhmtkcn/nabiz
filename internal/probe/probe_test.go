package probe

import (
	"os"
	"path/filepath"
	"testing"
)

func fakeRoot(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := Root
	Root = dir
	t.Cleanup(func() { Root = old })
}

func TestMemory(t *testing.T) {
	fakeRoot(t, map[string]string{"proc/meminfo": "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 250 kB\nSwapTotal: 200 kB\nSwapFree: 50 kB\n"})
	m, err := Memory()
	if err != nil {
		t.Fatal(err)
	}
	if m.Total != 1000*1024 || m.Available != 250*1024 || m.SwapFree != 50*1024 {
		t.Fatalf("got %+v", m)
	}
}

func TestLoadAndCores(t *testing.T) {
	fakeRoot(t, map[string]string{
		"proc/loadavg": "1.50 2.00 2.50 3/400 1234\n",
		"proc/stat":    "cpu 1 2 3 4 5 6 7 8 0 0\ncpu0 1 1 1 1 1 1 1 1 0 0\ncpu1 1 1 1 1 1 1 1 1 0 0\nintr 0\n",
	})
	l1, l5, _, n, err := Load()
	if err != nil || l1 != 1.5 || l5 != 2 || n != 2 {
		t.Fatalf("l1=%v l5=%v n=%v err=%v", l1, l5, n, err)
	}
}

func TestMountsSkipsPseudoAndUnescapes(t *testing.T) {
	fakeRoot(t, map[string]string{"proc/mounts": "proc /proc proc rw 0 0\n/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /mnt/my\\040data xfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n"})
	m, err := Mounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m[1].Point != "/mnt/my data" {
		t.Fatalf("got %+v", m)
	}
}

func TestInterfacesSkipVirtual(t *testing.T) {
	fakeRoot(t, map[string]string{
		"proc/net/dev":                 "Inter-|\n face |\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n  eth0: 100 10 3 1 0 0 0 0 200 20 2 4 0 0 0 0\nveth12: 1 1 9 9 0 0 0 0 1 1 9 9 0 0 0 0\n",
		"sys/class/net/eth0/operstate": "up\n",
	})
	ifs, err := Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	if len(ifs) != 1 || ifs[0].Name != "eth0" || ifs[0].RxErrs != 3 || ifs[0].TxDrop != 4 || ifs[0].OperState != "up" {
		t.Fatalf("got %+v", ifs)
	}
}

func TestTemperatures(t *testing.T) {
	fakeRoot(t, map[string]string{
		"sys/class/hwmon/hwmon0/name":        "coretemp\n",
		"sys/class/hwmon/hwmon0/temp1_input": "71500\n",
		"sys/class/hwmon/hwmon0/temp1_label": "Package id 0\n",
	})
	ts := Temperatures()
	if len(ts) != 1 || ts[0].Celsius != 71.5 || ts[0].Name != "coretemp/Package id 0" {
		t.Fatalf("got %+v", ts)
	}
}
