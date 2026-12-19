# NABIZ

**Keep your infrastructure alive.** Monitor. Protect. Recover.

*Nabız* means pulse in Turkish. Hekim is the physician; NABIZ watches the vital signs. An independent Linux health watchdog in Mehmet Akcin's Turkish infrastructure software family.

Experimental v0.4.0-dev (CI and production validation required). Single Go binary, standard library only, no central server, no vendor telemetry; explicitly configured alert and heartbeat destinations only. Not a replacement for external monitoring.

> **Before production use.** Use this software at your own risk. We
> recommend testing each release in a staging environment that mirrors
> production. In particular, verify alert delivery and test recovery actions
> under simulated failures.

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

Configure any combination of Slack, Teams Workflows, generic JSON, SMTP email, and SNMPv3. Every destination has its own bounded persistent FIFO (256 events), retry budget and delivery status. A failed Slack endpoint cannot block SNMP or email. Deliveries start concurrently with a maximum ten-second budget per channel per sampling cycle and a 30-second minimum retry delay after failure. Slow sampling or filesystem calls can still delay all work; this is not a hard real-time monitor. No vendor telemetry, no central controller, no listener.

HTTPS URLs (store in the protected environment file):
- NABIZ_SLACK_URL: Slack incoming webhook, text-only payload.
- NABIZ_TEAMS_URL: Teams Workflows webhook configured to accept Adaptive Cards without a separate bearer token.
- NABIZ_JSON_URL: structured Event JSON.
- Legacy NABIZ_WEBHOOK_URL and webhook_format still work; do not configure the same channel twice.

Email and SNMP settings are below. Each channel receives WARNING, CRITICAL, RECOVERED and REMEDIATION by default. Optional routing in JSON, for example:

```json
{"notification_routes":{"slack":["WARNING","CRITICAL","RECOVERED","REMEDIATION"],"email":["CRITICAL","RECOVERED"],"snmp":["CRITICAL","RECOVERED"]}}
```

An omitted channel receives all levels; an empty array suppresses its automatic notifications. Route by event level, not by a guessed root cause. Explicit test messages bypass routing and do not modify incident state or queues.

```sh
nabiz notify test --channel slack --config /etc/nabiz/config.json
nabiz notify test --channel snmp --config /etc/nabiz/config.json
nabiz notify test --channel all --config /etc/nabiz/config.json
nabiz notify status --json --config /etc/nabiz/config.json
nabiz pq -endpoint teams -config /etc/nabiz/config.json
```

Run with the same protected configuration/environment as the service. Status reads atomic disk snapshots without taking the writer lock; run with permission to read the private state directory and set state_dir explicitly if outside systemd. In-memory runs have no durable status snapshot. A successful test means transport accepted the request (or trap utility exited successfully), not a person received it. Test sends an actual labeled message to the configured destination. Test/status do not reveal endpoint URLs or credentials.

The systemd unit uses private persistent state; manual watch runs are in memory unless state_dir or STATE_DIRECTORY is set. Each queue uses atomic writes and fsync; delivery is at least once, so duplicates are possible. Overflow drops oldest and logs loss; persistence failures are logged, but monitoring continues. If a destination changes, its old queue is not replayed to the new endpoint; that channel is disabled until the administrator archives/reconciles its notify-CHANNEL/state.json (stop agent first). Other channels continue. On upgrade from v0.3 with existing shared state, retain original endpoint settings for migration: queued events replay to original destinations only, old state is archived, duplicates are possible if interrupted. A mismatched legacy fingerprint or unsafe migration requires manual reconciliation. Alert debouncing and prediction history still reset on restart. Local logs retain transitions subject to retention. Use an external heartbeat receiver for power/network loss.

## Post-quantum transport

`pq_mode` defaults to `preferred`. All modes require TLS 1.3 and normal certificate/hostname verification. The client explicitly offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. `preferred` allows classical fallback with a local warning and a routed security event on observed security-state transitions (HTTPS and implicit TLS SMTP); `strict` offers only these three hybrids and refuses non-hybrid handshakes before sending any HTTP payload; `compatible` permits classical TLS 1.3 silently while still offering hybrids. No TLS 1.2 fallback, redirects, insecure certificate bypass, session resumption or ambient HTTP proxy support. Strict delivery failures are retried under the bounded retry queue; do not rely on a single notification channel for availability. Local warnings remain available even when webhook delivery fails. Preferred-mode PQ events are buffered in memory until the next sampling cycle; strict handshake failures are not interpreted as proof of a classical-only server.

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

## P0: restricted remediation

The unprivileged watchdog never deletes files, even when started as root. Its legacy journal_cleanup option is dry-run only; actual cleanup requires the separate, optional root timer. Install its policy and units explicitly:

```sh
sudo install -m 0600 packaging/remediation.example.json /etc/nabiz/remediation.json
sudo install -m 0644 packaging/nabiz-remediate.service packaging/nabiz-remediate.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nabiz-remediate.timer
```

Policy defaults to disabled and dry-run. The root-owned policy permits only a critical threshold between 90 and 100. The timer independently measures the fixed /var/log/journal filesystem and, if explicitly enabled with dry_run false, invokes the fixed /usr/bin/journalctl command to vacuum archived journals older than 14 days. No agent-supplied paths, commands, network access, or arbitrary file deletion. The root-only persistent cooldown is saved before action (at most hourly); a missing or unsafe path, failed recheck, or state-write failure prevents action. The helper logs outcome, remeasures disk utilization, and publishes its latest result in a root-owned runtime file for the unprivileged agent to notify on. This is a latest-result channel, not a durable history; the helper journal is the full local audit trail subject to retention. A still-critical filesystem returns a nonzero status. Review audit retention and test on a disposable VM before allowing actual cleanup. Never enable it simply to silence alerts.

## P0: external heartbeat

Set NABIZ_HEARTBEAT_URL to an administrator-selected HTTPS dead-man-switch endpoint, with heartbeat_seconds (default 60). A GET is sent after a completed sampling cycle; it contains no metrics. The independent receiver must alert on missed pings (allow generous grace for slow checks). This tests agent reachability, not whether every monitored service is healthy. All heartbeat connections use the configured PQ mode, and the endpoint token is never logged. No redirect or TLS 1.2 fallback. Delivery failures and recoveries are logged locally.

```sh
nabiz pq -endpoint heartbeat -config /etc/nabiz/config.json
nabiz pq -endpoint smtp -config /etc/nabiz/config.json
```

These probes report verified key exchange only, not application delivery. SMTP probe expects the implicit TLS listener.

## P1: optional hardware and directory diagnostics

Core agent still has no external library dependencies. Enable individual checks in JSON:
- smart_devices: explicit /dev block devices, max eight; optional smartctl (smartmontools). Reads SMART health, NVMe critical warning, endurance, available spare and lifetime media errors. Device access is permission-dependent; do not grant broad root/device access to the agent. No self-tests or drive writes. A query may wake a sleeping drive.
- gpu: optional /usr/bin/nvidia-smi; temperature, utilization, VRAM and volatile uncorrectable ECC. Unsupported readings are unavailable, never zero. NVIDIA only; GPU-specific thermal limits may differ.
- thermal: Linux thermal zones, Celsius; generic warning/critical 85/95 C. SMART temperatures use 60/70 C. These are conservative generic indicators, not vendor limits.
- ecc: Linux EDAC corrected and uncorrected cumulative counters when exposed; nonzero counters are advisories, not proof of new errors.
- growth_dirs: explicit local absolute non-root directories, max eight. Measures allocated regular-file blocks, deduplicates hardlinks and excludes symlinks and other devices. Scan limits: 10,000 entries, 64 levels and best-effort two-second deadline; partial/unreadable scans are excluded from rates. Directory identity changes invalidate the comparison. growth_mib_hour defaults to 1024. A directory trend is diagnostic only; no arbitrary directory cleanup.
- hardware_seconds defaults to 300. Slow or stuck kernel calls can exceed nominal deadlines; avoid remote filesystems. Results are cached between collection cycles and hardware_sample_age reports age. Optional tools and kernel interfaces may not exist. Unavailable readings are explicitly reported but do not automatically assert hardware failure.

## P1: integrations

### Prometheus

Set prometheus_file to an absolute .prom path in a trusted, writable node_exporter textfile collector directory. Writes are atomic, no new listener. Configure node_exporter separately. The supplied service permits writes only to its own state directory unless an administrator adds a narrow ReadWritePaths override. Exported values: utilization percent, measurement with explicit unit, signal status (-1 unavailable, 0 normal, 1 advisory/warning, 2 critical), and sample timestamp. Percentage signal status reflects raw thresholds rather than debounced incident state. Alert externally on stale timestamps. Directory names and device names can be sensitive; protect access to metrics.

### Email (implicit TLS)

Optional environment variables NABIZ_SMTP_ADDR (host:port, typically 465), NABIZ_SMTP_FROM, NABIZ_SMTP_TO, and optional paired NABIZ_SMTP_USER / NABIZ_SMTP_PASSWORD. Use a root-protected environment file. Certificate and hostname verification, TLS 1.3, and the same hybrid PQ policy apply before authentication or message content. No plaintext SMTP, STARTTLS downgrade or insecure verification. Only one recipient per instance. Delivery tests against real SMTP providers remain pending.

### SNMPv3 informs (explicit classical exception)

Optional Net-SNMP snmpinform utility, SNMPv3 authPriv with SHA-256 and AES, administrator-assigned enterprise base OID (leading dot), or legacy trap and message OIDs. Configure NABIZ_SNMP_TARGET (host:port), NABIZ_SNMP_USER, NABIZ_SNMP_BASE_OID (or legacy NABIZ_SNMP_TRAP_OID plus NABIZ_SNMP_MESSAGE_OID), NABIZ_SNMP_CONFIG_DIR, and NABIZ_SNMP_ALLOW_CLASSICAL=1. Use a private snmp.conf with defAuthPassphrase and defPrivPassphrase; never pass secrets on the CLI. With DynamicUser, use systemd LoadCredential=snmp.conf:/etc/nabiz/snmp.conf and Environment=NABIZ_SNMP_CONFIG_DIR=%d in a service drop-in. The receiver must support SNMPv3 informs, the selected algorithms, user and OIDs. SNMPv3 is not post-quantum; strict mode rejects configuration of this destination. No silent classical fallback. Real NMS interoperability remains untested.

SNMP defaults to acknowledged informs. Optional NABIZ_SNMP_MODE=trap uses fire-and-forget SNMPv3 traps, requiring a unique stable NABIZ_SNMP_ENGINE_ID (hexadecimal 0x-prefixed 5–32 bytes) and corresponding receiver USM configuration, including engine time/boots handling. Do not infer receiver delivery from local trap success. Use informs unless compatibility requires traps. The structured MIB template is in mib/NABIZ-MIB.txt.in: replace @PEN@ with your assigned IANA private enterprise number and @SUBID@ with your allocated positive child arc, and set NABIZ_SNMP_BASE_OID=.1.3.6.1.4.1.PEN.SUBID using those same numbers. No official NABIZ enterprise number is claimed. The schema emits warning, critical, recovery, predicted exhaustion, hardware failure, remediation success/failure/notice, test and observed PQ fallback event codes. RemediationStarted is reserved, not emitted by the latest-result helper. SNMP payloads include host, metric, level, message and UTC timestamp; older single-string OIDs remain supported. Validate the rendered MIB and real NMS configuration before deployment.

## Remaining roadmap

P0/P1 and notification source implementations are experimental until validated. Next: production-like VM and hardware tests, persistent incident state, configurable per-device thermal limits, richer SMART/EDAC deltas, HTTP service checks, and DNS/NTP/BGP specialization. Post-quantum release signatures remain future work.

Apache-2.0. Provided as-is; no warranty.

## Project information

Project overview: [Nabız](https://mehmet.akcin.net/tools/nabiz/), an open-source project by [Mehmet Akcin](https://mehmet.akcin.net/).
