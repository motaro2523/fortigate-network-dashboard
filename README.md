# Network Dashboard

Real-time monitoring dashboard for **FortiGate 60F** (+ optional **MikroTik** integration).
Single-page Flask app + SQLite history, packaged as Docker.

Built for the use case where a FortiGate sits at the edge of an organization
LAN behind a MikroTik router, and you want one view that shows:

- Live CPU / Memory / Sessions / Bandwidth
- Web Activity per device (which IP visited what)
- Security Threats (DNS Filter / IPS / Antivirus / App Control)
- Application Usage (which device uses which apps)
- Per-IP device enrichment: **MAC address + hostname + OS detection**

## Why MikroTik?

If the FortiGate isn't the DHCP server / direct gateway of LAN devices,
its ARP table only sees the next-hop router. By pulling DHCP leases + ARP
from the MikroTik via REST API and merging them in, the dashboard can
attach MAC + hostname to every device that appears in FortiGate logs.

## Architecture

```
[LAN devices]
     │
[MikroTik]  ◄── /ip/arp + /ip/dhcp-server/lease (REST)
     │
[FortiGate]  ◄── REST: resource / interface / sessions / UTM logs
     │
[Internet]

[This Dashboard]  ──►  both routers, every REFRESH_SECONDS
       │
       └── SQLite (RETENTION_DAYS) ── Flask HTTP :5000
```

## Setup

### 1. FortiGate

Create a REST API admin:
- *System → Administrators → Create New → REST API Admin*
- *Administrator Profile:* `super_admin_readonly`
- *Trusted Hosts:* `<server-ip>/32`
- Copy the API token shown once.

Make sure the firewall policy you want to monitor has these UTM profiles
attached + `set logtraffic all`:
```
config firewall policy
    edit 1
        set utm-status enable
        set av-profile "default"
        set ips-sensor "default"
        set webfilter-profile "<profile with log-all-url enable>"
        set dnsfilter-profile "default"
        set application-list "<profile>"
        set logtraffic all
    next
end
```

### 2. MikroTik (optional)

On RouterOS 7.1+:
```
# Read-only user
/user add name=dashboard group=read password=<strong>

# Self-signed cert for HTTPS REST (one-time)
/certificate add name=root-ca common-name=mt-ca days-valid=3650 \
    key-usage=key-cert-sign,crl-sign
/certificate sign root-ca
/certificate add name=local-cert common-name=mikrotik days-valid=3650 \
    key-usage=digital-signature,key-encipherment,tls-server
/certificate sign local-cert ca=root-ca

# Enable REST, limit by source IP
/ip service set www-ssl certificate=local-cert \
    address=<server-ip>/32 disabled=no
```

Test:
```
curl -sk -u dashboard:<pass> https://<mikrotik-ip>/rest/system/resource
```

### 3. Server

```bash
git clone https://github.com/motaro2523/fortigate-network-dashboard.git
cd fortigate-network-dashboard
cp .env.example .env
# Edit .env — fill in FORTIGATE_API_TOKEN (+ MikroTik if used)
chmod 600 .env
docker compose up -d --build
docker logs -f fortigate-dashboard
```

Open `http://<server>:5000`.

## Configuration (.env)

| Variable | Required | Default | Notes |
|---|---|---|---|
| `FORTIGATE_HOST` | ✓ | `192.168.1.1` | Reachable from container |
| `FORTIGATE_API_TOKEN` | ✓ | — | REST API admin token |
| `FORTIGATE_VERIFY_SSL` | | `false` | Set `true` if FortiGate has trusted cert |
| `MIKROTIK_HOST` | | — | Leave empty to disable MikroTik enrichment |
| `MIKROTIK_USER` / `MIKROTIK_PASS` | | — | Required only with `MIKROTIK_HOST` |
| `MIKROTIK_VERIFY_SSL` | | `false` | |
| `REFRESH_SECONDS` | | `5` | Collector poll interval |
| `RETENTION_DAYS` | | `365` | SQLite auto-purge cutoff |

## Storage

SQLite file at `./data/fortigate.db` (mounted into the container).
The file is **created automatically on first run** — no manual import needed.
See [`schema.sql`](./schema.sql) for the table/index structure (reference only;
the app issues its own `CREATE TABLE IF NOT EXISTS` at startup).

Estimated size at 365-day retention with ~70 active devices: ~80–150 MB.
Note: with `DETAIL_RETENTION_DAYS=90` and a busy link, `security_events`
dominates growth — the live instance reached ~1.1 GB / 3M rows.

Tables auto-purge entries older than `RETENTION_DAYS` once per day:
- `bandwidth_history` (per-minute averages)
- `system_stats` (per-minute CPU/RAM/sessions)
- `web_activity` (per-day per-IP-per-host aggregates)
- `security_events` (per-day per-IP-per-threat aggregates)
- `ip_info` (one row per IP — MAC, hostname, device type)

## Security notes

- `.env` is in `.gitignore` — never commit.
- The dashboard exposes port 5000 on the host with **no authentication**.
  Put it behind a reverse proxy (nginx + basic auth) before exposing past
  the LAN.
- API tokens are sent to the FortiGate as bearer tokens; the connection is
  HTTPS but `FORTIGATE_VERIFY_SSL=false` is the practical default since most
  FortiGates use self-signed certs.
- The SQLite stores URLs visited per IP — treat the `data/` directory as
  log data (90-day retention is the Thai PDPA / Computer Crime Act minimum;
  365 days here is a generous default).

## License

Internal use. Not affiliated with Fortinet or MikroTik.
