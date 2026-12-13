# Nabız

*Nabız* is Turkish for "pulse." It's a small, dependency-free health checker for Linux servers: one static binary that reads `/proc` and `/sys` and tells you, in about a second, whether a box is fine.

It does two jobs:

- **One-shot check**: run it, read the result, use the exit code. It speaks the Nagios/Icinga exit-code convention, so it drops straight into existing monitoring.
- **Daemon**: serve `/health` (JSON, returns 503 when critical) and `/metrics` (Prometheus text) for load balancers, uptime monitors and Grafana.

## What it checks

| Check | Source | Default warn / crit |
|---|---|---|
| CPU busy | `/proc/stat`, sampled over 1s | 85% / 95% |
| I/O wait | `/proc/stat` | 20% / 40% |
| Load | `/proc/loadavg`, 5-min average **per core** | 1.5 / 3.0 |
| Memory | `MemTotal − MemAvailable` | 85% / 95% |
| Swap | `/proc/meminfo` (skipped if no swap) | 50% / 80% |
| Disk space | every real mount, `df` math | 80% / 90% |
| Inodes | every real mount | 80% / 90% |
| Temperature | hottest of thermal zones + hwmon (skipped in VMs) | 80°C / 90°C |
| File handles | `/proc/sys/fs/file-nr` | 80% / 90% |
| Network links | physical interfaces: link state, error and drop counters | warn on link down |
| Uptime | `/proc/uptime`: catches surprise reboots | warn under 10 min |

A probe that can't be read shows as `UNKNOWN` instead of failing the whole run.

## Install

```sh
git clone https://github.com/mhmtkcn/nabiz && cd nabiz
make            # static binary, no cgo
sudo make install
```

Requires Go 1.24 or newer to build. The binary runs on any Linux (amd64, arm64; `make release` builds both).

## Use

```sh
nabiz                 # human-readable report
nabiz -q              # only show problems
nabiz -json           # machine-readable
echo $?               # 0 OK · 1 WARN · 2 CRIT · 3 UNKNOWN
```

```
nabiz edge-mia-01 — WARN
  OK      cpu                        12.4% busy
  OK      load                       0.91 0.84 0.80 on 16 cores (0.05 per core, 5m)
  OK      memory                     41.2% used, 37.6 GiB of 62.8 GiB available
  WARN    disk:/var                  83.0% space used (xfs)
  OK      temperature                hottest sensor coretemp/Package id 0 at 54.0°C (9 sensors)
  OK      net:eno1                   up
```

Every threshold is a flag: `-cpu-warn`, `-cpu-crit`, `-mem-warn`, `-disk-crit`, `-temp-warn` and so on (`nabiz -h` lists them all). Setting a `-crit` to 0 turns that check's alerting off. Ignore mounts with `-skip-mounts /boot/efi,/snap/*`.

### Daemon mode

```sh
nabiz -listen 127.0.0.1:9711 -interval 15s
curl -s localhost:9711/health     # JSON, HTTP 503 when CRIT
curl -s localhost:9711/metrics    # Prometheus
```

Checks run on a timer, never per request, so a busy scraper can't make nabiz itself the CPU problem. A hardened systemd unit is in [`dist/nabiz.service`](dist/nabiz.service) (`sudo make install-service`).

It binds to localhost by default for a reason: health data tells an attacker a lot about a box. If you expose it, put it behind TLS (below) and a firewall.

## Post-quantum readiness

**Partly ready.**

- With `-tls-cert` and `-tls-key`, the daemon serves TLS 1.3 only and prefers the hybrid **X25519MLKEM768** key exchange (ML-KEM, FIPS 203), falling back to X25519 for older clients. Traffic recorded today can't be decrypted later by a quantum computer, as long as the client also supports ML-KEM (current Chrome, Firefox, curl with recent OpenSSL, Go 1.24+).
- **Not yet post-quantum:** certificate signatures. Your certificate is whatever you give it (usually RSA or ECDSA). Post-quantum certificates (ML-DSA) aren't supported by Go's TLS stack or the public CAs yet; nabiz will follow when they are.
- Without TLS (the default, localhost-only) there is no encryption at all, so nothing to be quantum-safe.

## Design choices

- No dependencies outside the Go standard library. Nothing to audit but this repo.
- No cgo, no root needed for the checks themselves.
- Reads only; nabiz never writes to the system or runs shell commands.
- Linux only, on purpose.

## License

BSD 3-Clause. See [LICENSE](LICENSE).

Built by [Mehmet Akcin](https://mehmet.akcin.net).
