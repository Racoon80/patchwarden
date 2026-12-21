# Patchwarden

**Know what runs in your homelab, see which of it is vulnerable, and patch it at night — only what you approved.**

Patchwarden takes an inventory of your Docker containers, Proxmox nodes, LXC containers, VMs, plain SSH servers and Unraid
boxes, matches what really runs against known CVEs (Trivy, with the CISA KEV list on top), and turns the result into a
short list of updates you can approve or reject. Approved updates run in a night window, one after the other, each with
a backup before and a health check after — and a rollback when the check fails.

Nothing is ever updated without an explicit yes.

> Screenshots: _coming soon_

## Features

- **Inventory** of Docker (local socket or over SSH), Proxmox VE nodes, LXC containers and VMs, Unraid OS, libvirt VMs
  and any Debian/Ubuntu host reachable over SSH.
- **Vulnerabilities** per target via [Trivy](https://trivy.dev): severity, fixable or not, and whether a CVE is on the
  CISA *Known Exploited Vulnerabilities* list.
- **Updates to approve**: one item per thing that can be updated, grouped by app (compose project). Approve, reject,
  snooze until a date, undo, or run one right now.
- **Night window**: approved items run from a start time until a last start time, docker first, Proxmox nodes one per
  night, the host Patchwarden runs on last.
- **Backups before every change**, streamed (zstd) to any S3-compatible store through rclone (RustFS, MinIO, …):
  appdata + compose/template config for containers, `vzdump` for LXC, files for servers, the flash drive for Unraid.
  A backup can be verified from the web page.
- **Rollback**: the old image is kept as `pw-rollback/<name>:<date>` and put back when the new one is not healthy;
  LXC containers get a ZFS snapshot and are rolled back to it.
- **Knows how each container was made**: Unraid templates, Docker Compose (including Unraid's compose.manager plugin),
  Nextcloud AIO (updated through its own mastercontainer, with its borg backup). Containers that share another
  container's network (`network_mode: service:`) are recreated after their parent.
- **Proxmox**: HA maintenance mode, `apt full-upgrade`, reboot, cluster and HA health checked before and after.
- **Unraid OS** updates with the old version kept in `/boot/previous`.
- **Web page** (React) with live progress, run history, audit log and a system page.
- **Users and roles**: `viewer`, `approver`, `admin`. Local users (scrypt + TOTP two-factor) and/or **OIDC** single
  sign-on (Authentik, Keycloak, …) with group → role mapping.
- **4 languages**: Lëtzebuergesch, Deutsch, Français, English (page and server messages).
- **Agent API**: a small Bearer-token HTTP API (IP allow-list) that returns a short chat text and takes decisions
  ("approve 1 3"), so a chat agent such as Hermes can send you the daily summary and pass your answer back.

## Quick start

```sh
mkdir patchwarden && cd patchwarden
curl -LO https://raw.githubusercontent.com/Racoon80/patchwarden/main/compose.yaml
curl -L -o targets.json https://raw.githubusercontent.com/Racoon80/patchwarden/main/app/targets.example.json
mkdir -p data secrets && chmod 700 secrets
# edit targets.json, then add the files described under "Secrets"
docker compose up -d
```

Open `http://<host>:8080`. On the first start, create the first admin from the shell:

```sh
docker exec -it patchwarden python3 /app/patchwarden.py user admin admin   # asks for a password
```

Everything else — schedule, targets, OIDC, the agent API — can then be set on the **Settings** page. The page saves to
`data/config.json`, which overrides `targets.json`.

## Secrets

Put these into `./secrets` (mounted read-only at `/secrets`), each `chmod 600`:

| File | What for |
|---|---|
| `id_ed25519` | SSH key Patchwarden uses to reach your hosts (as `root`, or the `user` set per host) |
| `known_hosts` | host keys of those hosts (strict host key checking is on) |
| `rustfs.env` | S3 store for backups: `RUSTFS_ENDPOINT=…`, `RUSTFS_ACCESS_KEY=…`, `RUSTFS_SECRET_KEY=…`, `RUSTFS_BUCKET=…` |
| `api.token` | optional: Bearer token of the agent API (a new one can also be made on the Settings page) |

The OIDC client secret is entered on the Settings page and stored in `data/secrets.json` (600).

## Configuration (`targets.json` / `data/config.json`)

| Key | Meaning |
|---|---|
| `scan_time` | daily inventory + CVE scan, `HH:MM` |
| `scan_host` | the Unraid entry Patchwarden runs on (default: the one with `"docker": "local"`) |
| `unraid` | `[{name, addr, docker: "local" \| "ssh"}]` — Unraid boxes; `local` uses the mounted Docker socket |
| `pve.nodes` | `{name: addr}` — Proxmox VE nodes; their LXC containers and VMs are found through the cluster |
| `pve.pinned` | HA services that a strict rule allows on one node only: `{"ct:100": {"pause_units": [...], "health": url}}`. They are stopped for the node's reboot and started after it. `pause_units` (e.g. a failover watchdog) are stopped on all nodes first and started again once `health` answers. Without an entry the update of that node is refused |
| `ssh_hosts` | `[{name, kind: "vps" \| "vm" \| "server", addr, user?, jump?, gateway?}]` — plain Debian/Ubuntu hosts. `gateway: true` warns that outside access drops while it reboots |
| `libvirt` | `{host, addr, map: {target id: VM name}, note: {VM name: why it is skipped}}` — VMs on an Unraid/libvirt host |
| `night_run_enabled` | run approved items at night at all |
| `night_time`, `night_last_start` | night window: start, and the last time a new item may start |
| `night_pve_last_start`, `night_unraid_last_start` | last start for Proxmox nodes / Unraid OS (they take longer) |
| `stable_seconds` | how long a container must stay healthy after an update |
| `rollback_keep_days` | how long rollback images and snapshots are kept |
| `min_free_gb` | no update starts with less free space (default 50); on Unraid choose more than the share's "Minimum free space" |
| `rematch_hours` | how often the stored software lists are matched against new CVEs (default 6) |
| `app.public_url` | `https://…` address for use away from home (web page, phone app, agents): opens port `PW_APP_PORT` (8081) with sign-in through your identity provider only and without settings, users, keys or logs. Point the reverse proxy there with the original Host, never at 8080. Push: `app.apns` `{key_id, team_id, topic}` and `apns.p8` in the secrets folder |
| `night_exclude` | container names never updated automatically (default `["patchwarden"]`) |
| `backup_store_containers` | containers the backup itself depends on (your S3 store): never stopped for a backup |
| `max_image_bytes`, `backup_max_bytes` | refuse images / backups above this size |
| `api_clients` | IP addresses allowed to use the agent API |
| `oidc`, `web`, `report` | set on the Settings page |

Environment variables: `PW_PORT` (8080), `PW_DATA` (`/data`), `PW_SECRETS` (`/secrets`), `PW_CONF`
(`/app/targets.json`), `PW_TRUSTED_PROXIES` (`127.0.0.1`, for a reverse proxy in front).

## What is refused on purpose

An item stays "by hand" (with the reason shown) when an automatic update would be guesswork: containers started with a
bare `docker run` (no template, no compose file), database images on a moving tag (`postgres:latest` may be a new major
version), images pinned by digest, and containers in `night_exclude`.

## Security

Patchwarden is an admin tool with a lot of reach — treat it like one:

- It mounts the **Docker socket** and holds **SSH keys** that log in to your hosts as root. Whoever controls it
  controls those machines.
- Run it **only on a trusted network**, behind your VPN; port 8080 must never
  face the internet. For use away from home see `app.public_url`: its port is limited on purpose.
- Use OIDC or TOTP for every account; give `viewer` to people who only need to look.
- Every decision and login is written to the audit log.

## Development

```sh
cd web && npm ci && npm run dev      # page with a built-in mock API (users admin / anna / tom, password "patchwarden")
npm run build                        # production bundle -> web/dist
npm run i18n                         # check that every text exists in de/fr/en
```

The backend is Python 3.13 + FastAPI (`app/`), the page React 18 + TypeScript + Vite (`web/`). The API is described
in [`docs/API.md`](docs/API.md). The Docker image is built for amd64 and arm64 by GitHub Actions on every push to
`main` and published as `ghcr.io/racoon80/patchwarden:latest`.

## License

[MIT](LICENSE)
