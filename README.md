# NetMapper V5

NetMapper V5 discovers hosts, open ports, banners, and roles across IP ranges. It optionally enriches results via SSH, WinRM, and SNMP collectors, then stores snapshots in SQLite with a built-in static web UI.

## Features
- Range and CIDR scanning with automatic network/broadcast exclusion
- SQLite snapshot database with JSON-based diff export
- Static web UI (`netmapper-v5-ui.html`)
- **SSH** collector (Linux/Unix): hostname, kernel, OS release, services, routes, listening sockets
- **WinRM** collector (Windows): hostname, OS info, services, listening TCP, computer info
- **SNMP** collector: system info, interfaces, IPs, routes, ARP, TCP/UDP endpoints, storage, devices, processes, installed software
- **Interactive credential prompts**: if credentials are omitted, the scanner prompts at runtime so you don't have to embed secrets in scripts

## Install

```bash
python3 -m pip install -r requirements.txt
```

Requirements include `paramiko`, `pywinrm`, `pysnmp`, and `pyasn1`.

## Quick start

Use the provided `Run.cmd` (Windows) for the standard full-enrichment routine, or run directly:

```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --label "Full Enriched Scan" \
  --db snapshots.db --outdir . --workers 128 --skip-ping \
  --enable-snmp --enable-ssh --enable-winrm
```

When `--enable-ssh` / `--enable-winrm` are used without inline credentials, the tool will **interactively prompt** for username and password so you can avoid hard-coding secrets in scripts or batch files. Press Enter at any prompt to skip that collector and run a minimized scan for that protocol.

## Scan examples

### Basic scan (discovery only)
```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --label "Baseline" --db snapshots.db --outdir . --workers 256
```

### SSH-enabled scan (prompted credentials)
```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --enable-ssh --label "SSH enriched" --db snapshots.db --outdir .
```

You can also pass credentials directly to avoid the prompt:
```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --enable-ssh --ssh-user myuser --ssh-pass 'mypassword' \
  --label "SSH enriched" --db snapshots.db --outdir .
```

### WinRM-enabled scan
```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --enable-winrm --winrm-user 'CORP\svc_scan' --winrm-pass 'mypassword' \
  --label "WinRM enriched" --db snapshots.db --outdir .
```

### SNMP-enabled scan
```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --enable-snmp --snmp-community public \
  --label "SNMP enriched" --db snapshots.db --outdir .
```

### Full combined collectors
```bash
python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
  --enable-ssh --ssh-user myuser --ssh-key ~/.ssh/id_rsa \
  --enable-winrm --winrm-user 'CORP\svc_scan' --winrm-pass 'mypassword' \
  --enable-snmp --snmp-community public \
  --label "Full enriched scan" --db snapshots.db --outdir .
```

## Diff examples

```bash
python3 netmapper_v5.py list --db snapshots.db
python3 netmapper_v5.py diff --db snapshots.db --old 1 --new 2 --outdir .
```

## Collector behavior
- SSH collector tries hostname, kernel, os-release, listening sockets, running services, and routes.
- WinRM collector tries hostname, OS info, running services, listening TCP sockets, and computer info.
- SNMP collector walks standard MIB-II and HOST-RESOURCES-MIB tables for interfaces, IPs, routes, ARP, TCP/UDP tables, storage, devices, processes, and installed software.
- Collectors run when enabled and when their service ports are open. If a collector fails, the scan continues and stores the failure reason in JSON.
- Role classification and OS guessing now incorporate SNMP sysDescr and interface data, adding tags like `snmp-managed`, `router`, `printer`, `switch`, `firewall`, `ups`, and `managed-server`.

## iTOP 3.2.x CSV Export

After any scan, NetMapper produces `itop_import/*.csv` files ready for iTOP's **Data Import** wizard. The export uses standard iTOP reconciliation keys and `->` notation for external keys (e.g., `org_id->name`, `location_id->name`).

### Supported classes
- **Server** — mapped from alive hosts with default or server-like roles
- **PC** — mapped from alive hosts with PC-like roles
- **Printer** — mapped from hosts tagged `printer`
- **NetworkDevice** — mapped from hosts tagged `switch`, `firewall`, `router`, or `ups`
- **PhysicalInterface** — one row per alive host, linked to its parent CI by name

### CSV columns per class
- **Server**: `name`, `org_id->name`, `status`, `business_criticity`, `location_id->name`, `brand_id->name`, `model_id->name`, `serialnumber`, `asset_number`, `managementip`, `osfamily_id->name`, `osversion_id->name`, `cpu`, `ram`, `description`
- **PC**: same as Server plus `type`
- **Printer**: `name`, `org_id->name`, `status`, `business_criticity`, `location_id->name`, `brand_id->name`, `model_id->name`, `serialnumber`, `asset_number`, `description`
- **NetworkDevice**: same as Server plus `networkdevicetype_id->name`
- **PhysicalInterface**: `name`, `connectableci_id->name`, `ipaddress`, `macaddress`, `ipgateway`, `ipmask`, `speed`, `comment`

### Usage with iTOP
1. Run a scan with the `--itop-org` flag (or use the default `Demo`):
   ```bash
   python3 netmapper_v5.py scan "192.168.100.1-192.168.109.253" \
     --label "iTOP baseline" --outdir . --workers 128 --skip-ping \
     --enable-snmp --itop-org "My Organization" --itop-location "Main DC"
   ```
2. Open iTOP **Admin tools > CSV Import**.
3. Choose the class (e.g., `Server`), upload `itop_import/Server.csv`, map fields, and run.
4. Import `PhysicalInterface.csv` **after** the CIs so `connectableci_id->name` resolves correctly.

### CLI options for iTOP export
- `--itop-org <name>` — target organization (default: `Demo`)
- `--itop-location <name>` — default location
- `--itop-brand <name>` — default brand
- `--itop-model <name>` — default model

## Notes
- Collector data is stored inside each host row as JSON.
- This is a discovery-oriented scanner, not a packet-truth NDR/EDR product.
- Dash ranges automatically skip `.0` (network) and `.255` (broadcast) addresses.
- iTOP CSVs are generated from the **same snapshot data** used for the web UI and diff engine, so they are always consistent with the scan results.
