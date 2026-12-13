# NABIZ

**Keep your infrastructure alive.** Monitor. Protect. Recover.

*Nabız* means pulse in Turkish. Hekim is the physician; NABIZ watches the vital signs. An independent Linux health watchdog in Mehmet Akcin's Turkish infrastructure software family.

Experimental v0.2.0-dev (CI and production validation required). Single Go binary, standard library only, no central server, no telemetry. Not a replacement for external monitoring.

## Quick start

```sh
go version # requires Go 1.27.5 or newer patched release
go test ./...
CGO_ENABLED=0 go build -trimpath -o nabiz ./cmd/nabiz
./nabiz check
./nabiz check -json
./nabiz doctor
./nabiz doctor -json
./nabiz watch -config config.example.json
```

`check` samples twice, does not send alerts or change anything, exits 0 for no detected issue, 2 for a warning or fault, 1 for invocation/configuration failure. `watch` reports transitions to stderr (systemd journal when installed). SIGTERM stops the agent. Config uses JSON with defaults; unknown keys are rejected.

## What is checked

CPU utilization averaged across CPUs; memory using MemAvailable; swap; disk utilization and inodes on configured paths; RX and TX bandwidth separately against manually configured Mbps; interface state; selected systemd units. A failed measurement is a critical fault rather than a healthy result. Unreported inode counters and absent swap are not applicable; unknown virtual interface state is informational. The first CPU and network samples warm up before reporting percentages. `check` uses a roughly one-second sample gap; `watch` uses the configured delay between cycles.

Default thresholds: warning 80% for 3 consecutive observations, critical 95% on detection, recovery at 75%, reminders every hour. After critical, a reading between warning and critical is a warning. Thresholds are shared across percentage metrics. RX/TX values can exceed 100% if the configured capacity is wrong. Specify only intended disks, interfaces and services; use stable paths; put exact mount points in both disks and require_mounts to detect missing mounts. For example, `"interfaces_mbps":{"eth0":10000}` monitors each direction of a 10 Gbps interface, and `"services":["nginx.service"]` checks nginx. Default is root filesystem only; no configured NIC or service checks.

## Notifications

Set `NABIZ_WEBHOOK_URL` to an administrator-controlled HTTPS webhook. `webhook_format` is `slack` (text payload) or `json` (structured event). No redirects; timeouts; secrets not logged. With no webhook, output is local only. Failed delivery retries an ordered FIFO of up to 256 events, coalescing adjacent same-metric reminders. Overflow drops the oldest event and logs the loss. The supplied systemd unit uses a private persistent state directory; manual watch runs are in memory unless state_dir is configured or STATE_DIRECTORY is set. State is atomically written and synced before delivery and after acknowledgments; delivery is at least once, so duplicates are possible. A disk write failure is logged and delivery can still be attempted; the durable guarantee is then lost. A changed webhook destination refuses to load the previous queue; archive state.json before switching. Metric alert thresholds and prediction history reset on restart. Local logs retain all emitted transitions subject to system log retention. Generic JSON is not a native Teams connector. The agent cannot alert if the host itself loses power or connectivity; use external heartbeat monitoring. Sampling can also be delayed by slow filesystem or service queries; avoid remote or unhealthy mounts. Not a hard real-time monitor.

## Post-quantum transport

`pq_mode` defaults to `preferred`. All modes require TLS 1.3 and normal certificate/hostname verification. The client explicitly offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. `preferred` allows classical fallback with a local warning on security-state transitions; `strict` offers only these three hybrids and refuses non-hybrid handshakes before sending any HTTP payload; `compatible` permits classical TLS 1.3 silently while still offering hybrids. No TLS 1.2 fallback, redirects, insecure certificate bypass, session resumption or ambient HTTP proxy support. Strict delivery failures are retried under the bounded retry queue; do not rely on a single notification channel for availability. Local warnings remain available even when webhook delivery fails.

```sh
export NABIZ_WEBHOOK_URL='https://your-configured-endpoint.example/webhook'
./nabiz pq -config config.example.json
./nabiz pq -config config.example.json -json
```

The command establishes a fresh verified TLS handshake to the configured host and port, under the same configured policy, but sends no HTTP request and prints no URL or secret. It reports the actual negotiated group and certificate key/signature algorithms separately. A hybrid key exchange does not imply quantum-resistant certificate authentication or end-to-end protection beyond the webhook TLS terminator. It reports unknown on failure (including strict policy mismatch, trust failure or unreachable endpoint); it does not infer a classical-only server from a failed handshake. Exit 0: verified hybrid; 2: classical or unverified handshake; 1: missing/invalid configuration or output error. The probe does not verify HTTP delivery. The source includes local TLS regression tests; check CI for this revision before deploying.

## Install as an unprivileged systemd service

```sh
sudo install -m 0755 nabiz /usr/local/bin/nabiz
sudo install -d -m 0755 /etc/nabiz
sudo install -m 0644 config.example.json /etc/nabiz/config.json
sudo install -m 0644 packaging/nabiz.service /etc/systemd/system/nabiz.service
sudo systemctl daemon-reload
sudo systemctl enable --now nabiz
journalctl -u nabiz -f
```

Optionally create `/etc/nabiz/webhook.env` as root, mode 0600, with `NABIZ_WEBHOOK_URL=https://...` and restart the service. Keep this secret out of Git. The systemd manager reads the environment file before launching the unprivileged agent.

## Preventive diagnostics

- `watch` estimates disk and inode exhaustion using a bounded two-hour history (up to 120 points), at least five samples across ten minutes, at least one percentage point of growth and a linear fit with R² >= 0.8. `forecast_hours` defaults to 24; zero disables forecasts. Forecasts are estimates, not guarantees. Filesystem identity/capacity changes, long gaps and significant drops reset history. An indeterminate trend does not send a false recovery.
- `require_mounts` detects when a configured exact mount point is missing, instead of silently reporting the parent filesystem. This does not establish that the correct device is mounted.
- Linux PSI checks report pressure advisories for 10-second averages at >=10% some stall or >=5% full stall. These are separate from utilization thresholds; unsupported PSI is reported as unavailable. NIC error/drop increments produce advisories immediately; counter resets are not treated as healthy.
- `doctor` includes all read-only checks and the five largest visible process RSS values locally (not sent to webhooks). RSS may include shared pages and is not proof of root cause. One-shot checks cannot predict exhaustion without watch history.

## Remediation: dry-run by default

`journal_cleanup` is off by default. If enabled, `cleanup_dry_run` defaults to true and emits a notice on critical disk events without deleting files. Actual cleanup requires both explicit `cleanup_dry_run: false` and a root invocation with a private persistent state directory. Do not weaken the supplied unprivileged service. The cooldown is persisted before any mutation; if state cannot be saved, cleanup is skipped. Critical usage and required mount presence are rechecked immediately before action. The only action remains `journalctl --directory=/var/log/journal --vacuum-time=14d`, restricted to the same device, once per hour. It can delete archived audit logs: review retention and compliance first. The action reports outcome and remeasures utilization. It never deletes arbitrary files, rotates active journals, restarts services, kills processes, reboots or changes firewall rules. Test on a disposable VM before enabling. A separately privileged helper remains planned.

## Remaining roadmap (not implemented)

SMART/NVMe, temperatures, GPU, ECC, bounded disk-directory attribution, HTTP checks, Prometheus, email/SNMP, external heartbeat, disk write-failure handling and persistent incident state improvements, separate privilege-limited remediation helper, Turkish/Spanish/Portuguese documentation. Production-like host validation remains necessary.

Apache-2.0. Provided as-is; no warranty.
