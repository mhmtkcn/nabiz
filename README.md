# NABIZ

**Keep your infrastructure alive.** Monitor. Protect. Recover.

*Nabız* means pulse in Turkish. Hekim is the physician; NABIZ watches the vital signs. An independent Linux health watchdog in Mehmet Akcin's Turkish infrastructure software family.

Experimental v0.1.0-pq-dev (source preview; Go 1.27.5 CI validation required). Single Go binary, standard library only, no central server, no telemetry. Not a replacement for external monitoring.

## Quick start

```sh
go version # requires Go 1.27.5 or newer patched release
go test ./...
CGO_ENABLED=0 go build -trimpath -o nabiz ./cmd/nabiz
./nabiz check
./nabiz check -json
./nabiz watch -config config.example.json
```

`check` samples twice, does not send alerts or change anything, exits 0 for no detected issue, 2 for a warning or fault, 1 for invocation/configuration failure. `watch` reports transitions to stderr (systemd journal when installed). SIGTERM stops the agent. Config uses JSON with defaults; unknown keys are rejected.

## What is checked

CPU utilization averaged across CPUs; memory using MemAvailable; swap; disk utilization and inodes on configured paths; RX and TX bandwidth separately against manually configured Mbps; interface state; selected systemd units. A failed measurement is a critical fault rather than a healthy result. Unreported inode counters and absent swap are not applicable; unknown virtual interface state is informational. The first CPU and network samples warm up before reporting percentages. `check` uses a roughly one-second sample gap; `watch` uses the configured delay between cycles.

Default thresholds: warning 80% for 3 consecutive observations, critical 95% on detection, recovery at 75%, reminders every hour. After critical, a reading between warning and critical is a warning. Thresholds are shared across percentage metrics. RX/TX values can exceed 100% if the configured capacity is wrong. Specify only intended disks, interfaces and services; use stable mount paths and verify mounts independently. For example, `"interfaces_mbps":{"eth0":10000}` monitors each direction of a 10 Gbps interface, and `"services":["nginx.service"]` checks nginx. Default is root filesystem only; no configured NIC or service checks.

## Notifications

Set `NABIZ_WEBHOOK_URL` to an administrator-controlled HTTPS webhook. `webhook_format` is `slack` (text payload) or `json` (structured event). No redirects; timeouts; secrets not logged. With no webhook, output is local only. Failed delivery retries the latest health event and latest remediation per metric on subsequent cycles, in memory; a restart loses that state. Local logs retain all emitted transitions subject to system log retention. Generic JSON is not a native Teams connector. The agent cannot alert if the host itself loses power or connectivity; use external heartbeat monitoring. Sampling can also be delayed by slow filesystem or service queries; avoid remote or unhealthy mounts. Not a hard real-time monitor.

## Post-quantum transport

`pq_mode` defaults to `preferred`. All modes require TLS 1.3 and normal certificate/hostname verification. The client explicitly offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. `preferred` allows classical fallback with a local warning on security-state transitions; `strict` offers only these three hybrids and refuses non-hybrid handshakes before sending any HTTP payload; `compatible` permits classical TLS 1.3 silently while still offering hybrids. No TLS 1.2 fallback, redirects, insecure certificate bypass, session resumption or ambient HTTP proxy support. Strict delivery failures are retried under the existing bounded in-memory queue; do not rely on a single notification channel for availability. Local warnings remain available even when webhook delivery fails.

```sh
export NABIZ_WEBHOOK_URL='https://your-configured-endpoint.example/webhook'
./nabiz pq -config config.example.json
./nabiz pq -config config.example.json -json
```

The command establishes a fresh verified TLS handshake to the configured host and port, under the same configured policy, but sends no HTTP request and prints no URL or secret. It reports the actual negotiated group and certificate key/signature algorithms separately. A hybrid key exchange does not imply quantum-resistant certificate authentication or end-to-end protection beyond the webhook TLS terminator. It reports unknown on failure (including strict policy mismatch, trust failure or unreachable endpoint); it does not infer a classical-only server from a failed handshake. Exit 0: verified hybrid; 2: classical or unverified handshake; 1: missing/invalid configuration or output error. The probe does not verify HTTP delivery. The development source includes local TLS regression tests; build and execute them with Go 1.27.5 before deploying.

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

## Remediation: deliberately off by default

The only implemented action is optional `journal_cleanup`: when a disk becomes critical, attempt `journalctl --directory=/var/log/journal --vacuum-time=14d` on the filesystem hosting the persistent journal, at most once per hour per process and only on critical events/reminders. This may delete archived audit logs; review retention, security and compliance requirements first. Active journals are not rotated or removed. It checks whether the journal and target are on the same device, logs the outcome and attempts to remeasure disk usage. It never deletes arbitrary files, restarts services, kills processes, reboots or changes firewall rules. The supplied service is unprivileged and refuses to run with cleanup enabled. Root invocation is required for this experimental action; prefer read-only mode until cleanup is validated on a disposable VM. Do not weaken the supplied unit just to enable cleanup. A separate restricted remediation helper is a future improvement.

## Roadmap (not implemented)

SMART/NVMe, temperatures, GPU, packet errors/drops, disk growth forecasting, mount identity verification, HTTP checks, Prometheus, email/SNMP, external heartbeat, persistent notification state, separate privilege-limited remediation helper, Turkish/Spanish/Portuguese documentation. Test on actual distributions and production-like hosts before rollout.

Apache-2.0. Provided as-is; no warranty.
