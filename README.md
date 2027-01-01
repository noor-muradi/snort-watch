<p align="left">
  <img src="./public/snort-watch-logo.svg" alt="Snort Watch" width="237" height="60" />
</p>

A lightweight Snort 2 IDS stack with a React console for alerts and rule management. A Node.js bridge converts Snort fast-alert lines to NDJSON.

This project was developed with assistance from AI tools. The project maintainer reviews and is responsible for the code, documentation, and release decisions.

> **Snort 2 vs. Snort 3:** Snort Watch currently packages Snort 2.9.20. Snort 2's `alert_fast` output is converted to JSONL by the bridge; this is not Snort 3's native JSON logger.

## Run with Docker Compose

The recommended deployment runs Snort, the alert bridge, and the console as containers. **You do not need to install Snort directly on the host.** Docker Engine and the Docker Compose plugin are required. The sensor uses Linux host networking to capture on a host interface.

1. Copy the sample configuration and edit it for the host:

   ```bash
   cp .env.example .env
   ```

   Set `SNORT_INTERFACE` to the Linux interface the sensor should monitor, and `SNORT_HOME_NET` to the protected network in CIDR notation. Choose an active interface and the network you intend to protect.

2. Validate and start the stack:

   ```bash
   docker compose config --quiet
   docker compose up --build -d
   docker compose ps
   docker compose logs --tail=50
   ```

The sensor image is based on Ubuntu 24.04 and uses its Snort 2.9.20 package plus the Node.js 24 runtime. It runs without systemd or `privileged` mode and drops all capabilities except `NET_RAW` and `NET_ADMIN`. If another Snort process is already capturing on the selected interface, stop it before starting the container sensor.

Open the console at **http://127.0.0.1:3100**. Check service health and recent alerts with:

```bash
curl http://127.0.0.1:3100/api/health
curl http://127.0.0.1:3100/api/alerts
```

Host networking lets the sensor capture on the selected host interface, but does not expose traffic switched between other devices. Monitoring that traffic requires a network TAP or switch mirror.

## Alerts and stored data

The sensor writes fast alerts to a shared `snort-logs` volume. The bridge reads them, converts recognized entries to JSONL, and appends them to `alerts-data`; the console reads that data read-only. Managed Snort rules are stored separately in `snort-rules`.

Retention is configured through the deployment environment, rather than the UI, so operators can manage storage policy with the rest of the Compose configuration:

- `ALERT_RETENTION_DAYS` controls normalized JSONL alert history; it defaults to 30 days.
- `SNORT_LOG_RETENTION_DAYS` controls how long rotated raw Snort log files are kept; it defaults to 7 days.
- `SNORT_LOG_ROTATE_SIZE_MB` rotates active Snort logs when any file reaches the configured size; it defaults to 100 MiB. Logs also rotate daily. Rotation briefly restarts Snort.

Copy `.env.example` to `.env` and adjust these values for the deployment. Alert history and log files persist in their volumes across container restarts; expiry and rotation are handled by the bridge and sensor-side manager. To stop the stack while keeping data:

```bash
docker compose down
```

To delete all Compose volumes, including alert history, Snort logs, and managed rules:

```bash
docker compose down --volumes
```

## Manage rules

Select **Rules** in the console to create custom alert rules or manage the official GPLv2 Snort Community Rules. The guided creator builds and previews a rule; **Save** validates it against Snort's configuration and applies it. Invalid changes are rejected, and failed Snort restarts restore the previous rule files.

The sensor-side rule manager is supervised with Snort. It is not exposed on a network port; the console reaches it through a private Unix socket shared by the two containers.

The Community Rules panel downloads the official archive from Snort and validates its contents and license. Only the community rules, license, and author credits are retained; VRT Certified Rules and the archive's `snort.conf` are not installed. Community signatures are under [GPLv2](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html); see the [Snort Community Rules page](https://www.snort.org/downloads/#rule-downloads).

## Local development

Node.js 22+ and npm are required for local application development. This mode does not install or run Snort. Point the bridge at an existing Snort fast-alert file if you want to test alert ingestion:

Run the long-lived bridge, API, and development server in separate terminals:

```bash
npm ci
npm test
npm run bridge
npm run api
npm run dev
```

Pull requests to `main` run the GitHub Actions checks in [pr-checks.yml](./.github/workflows/pr-checks.yml): Semgrep, Node.js tests and build, Docker image builds, and Trivy scans for high and critical vulnerabilities.

Set `SNORT_FAST_LOG` and `SNORT_JSON_LOG` to select the bridge input and JSONL output paths. The process running the bridge must be able to read the input file. For example:

```bash
SNORT_FAST_LOG=/path/to/snort.alert.fast SNORT_JSON_LOG=/path/to/alerts.jsonl npm run bridge
```

## Malware scanning

The **Malware scan** console section can start and stop on-demand scans, show detections and scan errors, and manually request a ClamAV signature update. Stopping a scan restarts the ClamAV daemon so the active `MULTISCAN` operation is terminated; the count worker remains available while it restarts. Signatures are also checked automatically every 12 hours. Scan history and update history persist in the `malware-data` volume; signature databases persist separately in `clamav-signatures`.

ClamAV scans only the single host directory configured by `SCAN_PATH` in `.env`, mounted read-only at `/scan`. For example, use `SCAN_PATH=/srv/scan-target`; the UI accepts only relative paths under that configured root. Leave the scan path blank or enter `.` to scan the whole root. Scan history displays the configured host path, resolving `.` to the scan root. The default `./scan-target` directory is provided for testing and ignored by Git. Do not point the scan root at `/` or another broad tree; use the narrowest directory needed. On Docker Desktop, host files must be in a directory shared with Docker.

The ClamAV daemon and its file-count endpoint run in one container and are not published to the host; the console reaches them only over a private Docker network. The scanner runs as the unprivileged `clamav` user, with all capabilities dropped except `DAC_READ_SEARCH`, which lets it read and traverse otherwise permission-restricted files under the configured scan directory. That directory remains mounted read-only; the scanner does not get access to other host paths. The endpoint counts regular files in the selected path when a scan starts and returns only the count to the console; it does not expose file contents or names. Both counting and ClamAV scanning allow up to 100 nested directories; the count is a snapshot, may differ from the files ClamAV ultimately processes if the tree changes, and is marked as a lower bound only when that limit is reached. The console needs write access to the signature database volume to run FreshClam and ask ClamAV to reload updated signatures. No files are deleted or quarantined. A clean result is not a guarantee that a file is safe, and detections can be false positives.

ClamAV requires significant memory to load signatures; budget about 4 GiB for the scanner, especially during database reloads. See the [official ClamAV Docker guidance](https://docs.clamav.net/manual/Installing/Docker.html) for memory and image-version details. The scanner image is based on the `clamav/clamav-debian:1.5` feature release and adds the Node.js count endpoint.

## Dashboard behavior

- The console refreshes every five seconds and filters by severity. Search covers messages, signatures, IP addresses, ports, and protocols.
- The API returns all records in the retained alert history. Use the **From** and **To** date fields to filter the listing; table pagination only controls how many matching rows are displayed at once.
- The alert table shows 10 rows per page by default, with 10, 25, 50, or 100 rows per page.
- Priority 1/2/3 maps to Critical/High/Medium; priority 4 or above maps to Low. Alerts without priority are shown as “No priority.”
- The bridge follows file rotation and truncation and emits one JSON object per recognized fast-alert line.
- Fast-alert conversion preserves the metadata available in that format; it cannot provide packet fields Snort did not log.
- The alert page includes an English-labeled geographic heatmap of public source and destination IPs, weighted by the number of retained alerts involving each IP. Private, reserved, and unmapped IPs are excluded. Use the **Light map**/**Dark map** control to change the OpenFreeMap vector basemap; the selected style is remembered in the browser. The map shows English name fields only, so locations without an English name may have no label. Map viewing makes requests to the public tile service.
- Public source and destination IPs in alert rows link to an IP detail page with location, ASN, company, AS type, city, state, and country information fetched directly from IPinfo in your browser. Opening a detail page sends that IP address to `ipinfo.io`.

The console downloads the MaxMind GeoLite2 City database automatically at startup and checks for updates every seven days. Create a [free MaxMind account](https://www.maxmind.com/en/geolite2/signup), generate a GeoLite2 license key, and set `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` in `.env`; the database is stored in the persistent `maxmind-data` volume. The credentials are used only by the console for database downloads and must not be committed. Without valid credentials, the rest of the console remains available but the heatmap cannot load.

The console shows no alerts until traffic matches an enabled Snort rule. If the feed is unexpectedly empty, check `docker compose ps`, the sensor and bridge logs, and the health and alerts endpoints above.

## Security

Compose publishes the console only on localhost. Do not expose port `3100` to untrusted networks or reverse-proxy it without adding authentication and an authorization model. The sensor uses host networking and packet-capture capabilities; review the interface and protected-network values before startup.

## License

Snort Watch source code and documentation are licensed under the [MIT License](./LICENSE). GPLv2 Community Rules are downloaded separately from the official Snort source and are not included in this repository.
