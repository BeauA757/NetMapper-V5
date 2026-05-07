#!/usr/bin/env python3
import argparse, concurrent.futures, csv, datetime as dt, ipaddress, json, os, platform, re, socket, sqlite3, subprocess, sys, time, types
from pathlib import Path

try:
    import paramiko
except Exception:
    paramiko = None
try:
    import winrm
except Exception:
    winrm = None
try:
    import pysnmp
except Exception:
    pysnmp = None

DB_SCHEMA = '''
CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  label TEXT,
  target_spec TEXT NOT NULL,
  notes TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
  snapshot_id INTEGER NOT NULL,
  ip TEXT NOT NULL,
  alive INTEGER NOT NULL,
  hostname TEXT,
  os_guess TEXT,
  roles_json TEXT,
  open_ports_json TEXT,
  banners_json TEXT,
  latency_ms REAL,
  collector_json TEXT,
  PRIMARY KEY (snapshot_id, ip),
  FOREIGN KEY(snapshot_id) REFERENCES snapshots(id)
);
'''
COMMON_PORTS = [22,53,80,88,135,139,389,443,445,636,1433,1521,3306,3389,5432,5985,5986,8000,8080,8443,9000]
HTTP_PORTS = {80,443,8000,8080,8443,9000}


def now_iso():
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat()

def ensure_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(DB_SCHEMA)
    conn.commit()
    return conn

def ip_to_int(ip): return int(ipaddress.ip_address(ip))
def int_to_ip(i): return str(ipaddress.ip_address(i))

def expand_target(spec):
    spec = spec.strip()
    if '/' in spec:
        net = ipaddress.ip_network(spec, strict=False)
        return [str(ip) for ip in net.hosts()]
    if '-' in spec:
        left, right = [x.strip() for x in spec.split('-', 1)]
        a, b = ip_to_int(left), ip_to_int(right)
        if b < a: raise ValueError('Range end is before start')
        return [int_to_ip(i) for i in range(a, b + 1) if ipaddress.ip_address(i).packed[-1] not in (0, 255)]
    return [spec]

def ping_host(ip, timeout=800):
    system = platform.system().lower()
    if system == 'windows': cmd = ['ping','-n','1','-w',str(timeout),ip]
    else: cmd = ['ping','-c','1','-W',str(max(1, round(timeout/1000))),ip]
    started = time.perf_counter()
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=max(2, timeout/1000 + 1.5))
        return proc.returncode == 0, round((time.perf_counter()-started)*1000,2)
    except Exception:
        return False, None

def resolve_hostname(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except Exception: return None

def tcp_probe(ip, port, timeout=0.6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    started = time.perf_counter()
    try:
        s.connect((ip, port))
        return True, round((time.perf_counter()-started)*1000,2), s
    except Exception:
        s.close(); return False, None, None

def grab_banner(sock, port):
    try:
        if port in HTTP_PORTS:
            sock.sendall(b'HEAD / HTTP/1.0\r\nHost: scan\r\nUser-Agent: netmapper-v5\r\n\r\n')
        else:
            try: sock.sendall(b'\r\n')
            except Exception: pass
        data = sock.recv(512)
        text = data.decode('utf-8', errors='ignore').strip()
        return re.sub(r'\s+', ' ', text)[:220] if text else None
    except Exception:
        return None
    finally:
        try: sock.close()
        except Exception: pass

def classify_roles(open_ports, hostname, banners, collector):
    roles=[]; ps=set(open_ports); hn=(hostname or '').lower(); blob=' '.join([hn]+[b for b in banners.values() if b]).lower()
    cblob=json.dumps(collector or {}).lower()
    if ps & {80,443,8080,8443,8000,9000}: roles.append('web')
    if ps & {445,139,135}: roles.append('windows')
    if 3389 in ps: roles.append('rdp')
    if ps & {389,636,88} or any(x in blob for x in ['ldap','kerberos','domain','dc']): roles.append('directory')
    if 53 in ps: roles.append('dns')
    if 22 in ps: roles.append('ssh')
    if 1433 in ps: roles.append('mssql')
    if 3306 in ps: roles.append('mysql')
    if 5432 in ps: roles.append('postgres')
    if 1521 in ps: roles.append('oracle')
    if 5985 in ps or 5986 in ps: roles.append('winrm')
    if any(x in blob for x in ['microsoft-iis','iis']): roles.append('iis')
    if any(x in blob for x in ['apache','nginx']): roles.append('reverse-proxy')
    if 'synology' in blob: roles.append('nas')
    if any(x in cblob for x in ['activedirectory','ntds','domainrole']): roles.append('directory')
    snmp = collector.get('snmp', {}) if collector else {}
    if snmp and snmp.get('ok'):
        roles.append('snmp-managed')
        if any(isinstance(snmp.get(k), list) and snmp[k] for k in ['routes','route_next_hops']):
            roles.append('router')
        snmp_blob = json.dumps(snmp).lower()
        if any(x in snmp_blob for x in ['printer','copier','canon','hp ','xerox','epson','lexmark']): roles.append('printer')
        if any(x in snmp_blob for x in ['switch','cisco','juniper','arista','huawei','mikrotik','ubiquiti','netgear','d-link']): roles.append('switch')
        if any(x in snmp_blob for x in ['firewall','palo alto','fortinet','sonicwall','checkpoint']): roles.append('firewall')
        if any(x in snmp_blob for x in ['ups','apc','eaton','tripp lite','uninterruptible']): roles.append('ups')
        if any(isinstance(snmp.get(k), list) and snmp[k] for k in ['storage','devices']): roles.append('managed-server')
    if not roles and ps: roles.append('generic-service-host')
    return sorted(set(roles))

def infer_os(open_ports, hostname, banners, collector):
    blob=' '.join([(hostname or '')]+[b for b in banners.values() if b]).lower() + ' ' + json.dumps(collector or {}).lower()
    ps=set(open_ports)
    if ps & {135,139,445,3389,5985,5986} or 'microsoft' in blob or 'windows' in blob: return 'windows-ish'
    if 22 in ps or any(x in blob for x in ['ubuntu','debian','centos','red hat','nginx','apache','linux']): return 'linux-ish'
    snmp = collector.get('snmp', {}) if collector else {}
    if snmp and snmp.get('ok'):
        snmp_blob = json.dumps(snmp).lower()
        if any(x in snmp_blob for x in ['cisco','juniper','arista','huawei','mikrotik','ubiquiti','router','switch','firewall']): return 'network-device'
        if any(x in snmp_blob for x in ['synology','nas','qnap']): return 'nas'
        if 'windows' in snmp_blob or 'win32' in snmp_blob: return 'windows-ish'
        if any(x in snmp_blob for x in ['linux','ubuntu','debian','centos','red hat','fedora']): return 'linux-ish'
        if any(x in snmp_blob for x in ['printer','canon','hp ','xerox','epson']): return 'printer'
        if any(x in snmp_blob for x in ['ups','apc','eaton','tripp lite']): return 'ups'
    return 'unknown'

def ssh_collect(ip, username, password=None, key_file=None, timeout=5):
    if not paramiko:
        return {'enabled': True, 'ok': False, 'error': 'paramiko not installed'}
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, username=username, password=password, key_filename=key_file, timeout=timeout, auth_timeout=timeout, banner_timeout=timeout, look_for_keys=not password)
        cmds = {
            'hostname': 'hostname',
            'kernel': 'uname -sr',
            'os_release': 'cat /etc/os-release 2>/dev/null | head -20',
            'listening': 'ss -tulpen 2>/dev/null | head -200 || netstat -tulpen 2>/dev/null | head -200',
            'services': 'systemctl list-units --type=service --state=running 2>/dev/null | head -100 || service --status-all 2>/dev/null | head -100',
            'routes': 'ip route 2>/dev/null | head -50',
        }
        out={}
        for k, cmd in cmds.items():
            _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            text = stdout.read().decode('utf-8', errors='ignore').strip()
            err = stderr.read().decode('utf-8', errors='ignore').strip()
            out[k] = text or err
        out['enabled']=True; out['ok']=True
        return out
    except Exception as e:
        return {'enabled': True, 'ok': False, 'error': str(e)}
    finally:
        try: client.close()
        except Exception: pass

def winrm_collect(ip, username, password, ssl=False, port=None, timeout=8):
    if not winrm:
        return {'enabled': True, 'ok': False, 'error': 'pywinrm not installed'}
    scheme = 'https' if ssl else 'http'
    port = port or (5986 if ssl else 5985)
    endpoint = f'{scheme}://{ip}:{port}/wsman'
    try:
        sess = winrm.Session(endpoint, auth=(username, password), transport='ntlm', server_cert_validation='ignore', read_timeout_sec=timeout, operation_timeout_sec=timeout)
        ps = r'''$h=$env:COMPUTERNAME; $os=(Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | ConvertTo-Json -Compress); $svc=(Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object -First 50 Name,DisplayName,Status | ConvertTo-Json -Compress); $tcp=(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -First 100 LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress); $comp=(Get-ComputerInfo | Select-Object WindowsProductName,WindowsVersion,OsHardwareAbstractionLayer,OsArchitecture,CsDomain,OsName | ConvertTo-Json -Compress); Write-Output ('HOSTNAME='+$h); Write-Output ('OS='+$os); Write-Output ('SERVICES='+$svc); Write-Output ('TCP='+$tcp); Write-Output ('COMPINFO='+$comp)'''
        r = sess.run_ps(ps)
        if r.status_code != 0:
            return {'enabled': True, 'ok': False, 'error': r.std_err.decode('utf-8', errors='ignore')[:500]}
        txt = r.std_out.decode('utf-8', errors='ignore')
        result = {'enabled': True, 'ok': True, 'raw': txt[:8000]}
        for key in ['HOSTNAME','OS','SERVICES','TCP','COMPINFO']:
            m = re.search(rf'{key}=(.*)', txt)
            if m: result[key.lower()] = m.group(1).strip()
        return result
    except Exception as e:
        return {'enabled': True, 'ok': False, 'error': str(e)}

def _snmp_get(ip, oids, community='public', port=161, timeout=3):
    from pysnmp.hlapi import SnmpEngine, CommunityData, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity, getCmd
    results = {}
    try:
        gen = getCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((ip, port), timeout=timeout, retries=0),
            ContextData(),
            *[ObjectType(ObjectIdentity(oid)) for oid in oids])
        errorIndication, errorStatus, errorIndex, varBinds = next(gen)
        if errorIndication:
            return {'error': str(errorIndication)}
        if errorStatus:
            return {'error': f'{errorStatus.prettyPrint()}'}
        for varBind in varBinds:
            oid_str = str(varBind[0])
            val = str(varBind[1].prettyPrint())
            results[oid_str] = val
    except Exception as e:
        return {'error': str(e)}
    return results

def _snmp_walk(ip, oid, community='public', port=161, timeout=3, max_rows=500):
    from pysnmp.hlapi import SnmpEngine, CommunityData, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity, nextCmd
    results = []
    try:
        gen = nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((ip, port), timeout=timeout, retries=0),
            ContextData(),
            ObjectType(ObjectIdentity(oid)))
        for row_num, (errorIndication, errorStatus, errorIndex, varBinds) in enumerate(gen, 1):
            if errorIndication:
                return {'error': str(errorIndication)}
            if errorStatus:
                return {'error': f'{errorStatus.prettyPrint()}'}
            for varBind in varBinds:
                oid_str = str(varBind[0])
                val = str(varBind[1].prettyPrint())
                if 'NoSuchObject' in val or 'NoSuchInstance' in val or 'EndOfMibView' in val:
                    return results
                if not oid_str.startswith(oid):
                    return results
                results.append((oid_str, val))
            if row_num >= max_rows:
                break
        return results
    except Exception as e:
        return {'error': str(e)}

def snmp_collect(ip, community='public', port=161, timeout=3):
    if not pysnmp:
        return {'enabled': True, 'ok': False, 'error': 'pysnmp not installed'}
    scalars = _snmp_get(ip, [
        '1.3.6.1.2.1.1.1.0',
        '1.3.6.1.2.1.1.2.0',
        '1.3.6.1.2.1.1.3.0',
        '1.3.6.1.2.1.1.4.0',
        '1.3.6.1.2.1.1.5.0',
        '1.3.6.1.2.1.1.6.0',
    ], community, port, timeout)
    if isinstance(scalars, dict) and 'error' in scalars:
        return {'enabled': True, 'ok': False, 'error': scalars['error']}
    out = {
        'enabled': True, 'ok': True, 'system': scalars,
        'interfaces': _snmp_walk(ip, '1.3.6.1.2.1.2.2.1.2', community, port, timeout, 200),
        'interface_types': _snmp_walk(ip, '1.3.6.1.2.1.2.2.1.3', community, port, timeout, 200),
        'interface_speeds': _snmp_walk(ip, '1.3.6.1.2.1.2.2.1.5', community, port, timeout, 200),
        'interface_macs': _snmp_walk(ip, '1.3.6.1.2.1.2.2.1.6', community, port, timeout, 200),
        'interface_status': _snmp_walk(ip, '1.3.6.1.2.1.2.2.1.8', community, port, timeout, 200),
        'ip_addresses': _snmp_walk(ip, '1.3.6.1.2.1.4.20.1.1', community, port, timeout, 200),
        'ip_masks': _snmp_walk(ip, '1.3.6.1.2.1.4.20.1.3', community, port, timeout, 200),
        'routes': _snmp_walk(ip, '1.3.6.1.2.1.4.21.1.1', community, port, timeout, 200),
        'route_next_hops': _snmp_walk(ip, '1.3.6.1.2.1.4.21.1.7', community, port, timeout, 200),
        'route_types': _snmp_walk(ip, '1.3.6.1.2.1.4.21.1.8', community, port, timeout, 200),
        'tcp_connections': _snmp_walk(ip, '1.3.6.1.2.1.6.13.1.1', community, port, timeout, 300),
        'udp_endpoints': _snmp_walk(ip, '1.3.6.1.2.1.7.5.1.1', community, port, timeout, 300),
        'udp_ports': _snmp_walk(ip, '1.3.6.1.2.1.7.5.1.2', community, port, timeout, 300),
        'arp_macs': _snmp_walk(ip, '1.3.6.1.2.1.4.22.1.2', community, port, timeout, 300),
        'arp_ips': _snmp_walk(ip, '1.3.6.1.2.1.4.22.1.3', community, port, timeout, 300),
        'storage': _snmp_walk(ip, '1.3.6.1.2.1.25.2.3.1.3', community, port, timeout, 100),
        'storage_size': _snmp_walk(ip, '1.3.6.1.2.1.25.2.3.1.5', community, port, timeout, 100),
        'storage_used': _snmp_walk(ip, '1.3.6.1.2.1.25.2.3.1.6', community, port, timeout, 100),
        'devices': _snmp_walk(ip, '1.3.6.1.2.1.25.3.2.1.3', community, port, timeout, 100),
        'device_status': _snmp_walk(ip, '1.3.6.1.2.1.25.3.2.1.5', community, port, timeout, 100),
        'processes': _snmp_walk(ip, '1.3.6.1.2.1.25.4.2.1.2', community, port, timeout, 200),
        'process_paths': _snmp_walk(ip, '1.3.6.1.2.1.25.4.2.1.4', community, port, timeout, 200),
        'process_params': _snmp_walk(ip, '1.3.6.1.2.1.25.4.2.1.5', community, port, timeout, 200),
        'software': _snmp_walk(ip, '1.3.6.1.2.1.25.6.3.1.2', community, port, timeout, 200),
        'software_type': _snmp_walk(ip, '1.3.6.1.2.1.25.6.3.1.4', community, port, timeout, 200),
    }
    return out

def scan_host(ip, ports, ping_timeout, port_timeout, skip_ping=False, ssh_args=None, winrm_args=None, snmp_args=None):
    alive, latency = (True, None) if skip_ping else ping_host(ip, ping_timeout)
    hostname = resolve_hostname(ip) if alive else None
    open_ports, banners = [], {}
    collector = {}
    if alive:
        for p in ports:
            ok, _, sock = tcp_probe(ip, p, port_timeout)
            if ok:
                open_ports.append(p)
                banners[str(p)] = grab_banner(sock, p)
        if ssh_args and 22 in open_ports:
            collector['ssh'] = ssh_collect(ip, ssh_args['username'], ssh_args.get('password'), ssh_args.get('key_file'), ssh_args.get('timeout', 5))
            if collector['ssh'].get('ok') and not hostname:
                hostname = collector['ssh'].get('hostname') or hostname
        if winrm_args and ({5985,5986} & set(open_ports)):
            collector['winrm'] = winrm_collect(ip, winrm_args['username'], winrm_args['password'], winrm_args.get('ssl', False), winrm_args.get('port'), winrm_args.get('timeout', 8))
            if collector['winrm'].get('ok') and not hostname:
                hostname = collector['winrm'].get('hostname') or hostname
        if snmp_args:
            collector['snmp'] = snmp_collect(ip, snmp_args['community'], snmp_args.get('port', 161), snmp_args.get('timeout', 5))
            if collector['snmp'].get('ok') and not hostname:
                hostname = collector['snmp'].get('system', {}).get('1.3.6.1.2.1.1.5.0') or hostname
    roles = classify_roles(open_ports, hostname, banners, collector) if alive else []
    os_guess = infer_os(open_ports, hostname, banners, collector) if alive else 'unknown'
    return {'ip': ip,'alive': alive,'hostname': hostname,'os_guess': os_guess,'roles': roles,'open_ports': open_ports,'banners': banners,'latency_ms': latency,'collector': collector}

def save_snapshot(conn, label, target_spec, notes, hosts):
    cur = conn.cursor()
    cur.execute('INSERT INTO snapshots(created_at, label, target_spec, notes) VALUES (?, ?, ?, ?)', (now_iso(), label, target_spec, notes))
    sid = cur.lastrowid
    cur.executemany('INSERT INTO hosts(snapshot_id, ip, alive, hostname, os_guess, roles_json, open_ports_json, banners_json, latency_ms, collector_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [(
        sid, h['ip'], 1 if h['alive'] else 0, h.get('hostname'), h.get('os_guess'), json.dumps(h.get('roles', [])), json.dumps(h.get('open_ports', [])), json.dumps(h.get('banners', {})), h.get('latency_ms'), json.dumps(h.get('collector', {}))
    ) for h in hosts])
    conn.commit(); return sid

def load_snapshot(conn, sid):
    cur = conn.cursor()
    snap = cur.execute('SELECT id, created_at, label, target_spec, notes FROM snapshots WHERE id=?', (sid,)).fetchone()
    if not snap: raise ValueError(f'Snapshot {sid} not found')
    rows = cur.execute('SELECT ip, alive, hostname, os_guess, roles_json, open_ports_json, banners_json, latency_ms, collector_json FROM hosts WHERE snapshot_id=? ORDER BY ip', (sid,)).fetchall()
    hosts=[]
    for r in rows:
        hosts.append({'ip': r[0], 'alive': bool(r[1]), 'hostname': r[2], 'os_guess': r[3], 'roles': json.loads(r[4] or '[]'), 'open_ports': json.loads(r[5] or '[]'), 'banners': json.loads(r[6] or '{}'), 'latency_ms': r[7], 'collector': json.loads(r[8] or '{}')})
    return {'snapshot': {'id': snap[0], 'created_at': snap[1], 'label': snap[2], 'target_spec': snap[3], 'notes': snap[4]}, 'hosts': hosts}

def diff_snapshots(old_hosts, new_hosts):
    old={h['ip']:h for h in old_hosts}; new={h['ip']:h for h in new_hosts}; added=[]; removed=[]; changed=[]
    for ip in sorted(new.keys()-old.keys(), key=ip_to_int): added.append(new[ip])
    for ip in sorted(old.keys()-new.keys(), key=ip_to_int): removed.append(old[ip])
    for ip in sorted(new.keys()&old.keys(), key=ip_to_int):
        a,b=old[ip],new[ip]; delta={}
        for k in ['alive','hostname','os_guess']:
            if a.get(k)!=b.get(k): delta[k]={'old':a.get(k),'new':b.get(k)}
        for k in ['roles','open_ports']:
            if sorted(a.get(k,[]))!=sorted(b.get(k,[])): delta[k]={'old':sorted(a.get(k,[])),'new':sorted(b.get(k,[]))}
        if json.dumps(a.get('collector',{}), sort_keys=True) != json.dumps(b.get('collector',{}), sort_keys=True):
            delta['collector']={'old':'changed','new':'changed'}
        if delta: changed.append({'ip':ip,'changes':delta,'old':a,'new':b})
    return {'added':added,'removed':removed,'changed':changed}

def export_snapshot_json(path, snapshot_obj): path.write_text(json.dumps(snapshot_obj, indent=2), encoding='utf-8')
def export_diff_json(path, diff_obj): path.write_text(json.dumps(diff_obj, indent=2), encoding='utf-8')

def export_hosts_csv(path, hosts):
    with path.open('w', newline='', encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(['ip','alive','hostname','os_guess','roles','open_ports','latency_ms','collector_ok'])
        for h in hosts:
            collector = h.get('collector', {})
            ok = any(v.get('ok') for v in collector.values() if isinstance(v, dict)) if collector else False
            w.writerow([h['ip'], h['alive'], h.get('hostname') or '', h.get('os_guess') or '', ';'.join(h.get('roles',[])), ';'.join(map(str,h.get('open_ports',[]))), h.get('latency_ms') or '', ok])

def export_diff_csv(path, diff_obj):
    with path.open('w', newline='', encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(['change_type','ip','field','old','new'])
        for h in diff_obj['added']: w.writerow(['added',h['ip'],'','','host discovered'])
        for h in diff_obj['removed']: w.writerow(['removed',h['ip'],'host missing','',''])
        for c in diff_obj['changed']:
            for field, vals in c['changes'].items():
                w.writerow(['changed', c['ip'], field, json.dumps(vals['old']), json.dumps(vals['new'])])

def render_web_ui(path):
    html='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NetMapper V5</title><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet"><style>:root,[data-theme="light"]{--bg:#f7f6f2;--surface:#f9f8f5;--surface2:#fbfbf9;--off:#f3f0ec;--border:#d4d1ca;--text:#28251d;--muted:#7a7974;--pri:#01696f;--good:#437a22;--warn:#964219;--bad:#a12c7b;--shadow:0 12px 32px rgba(0,0,0,.08)}[data-theme="dark"]{--bg:#171614;--surface:#1c1b19;--surface2:#201f1d;--off:#22211f;--border:#393836;--text:#cdccca;--muted:#8e8c89;--pri:#4f98a3;--good:#6daa45;--warn:#e8af34;--bad:#d163a7;--shadow:0 12px 32px rgba(0,0,0,.35)}*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,sans-serif;background:var(--bg);color:var(--text)}button,input{font:inherit}table{border-collapse:collapse;width:100%}.header{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;border-bottom:1px solid var(--border);position:sticky;top:0;background:color-mix(in srgb,var(--bg) 85%, transparent);backdrop-filter:blur(12px)}.wrap{display:grid;grid-template-columns:300px 1fr;min-height:calc(100vh - 60px)}.side{padding:20px;border-right:1px solid var(--border);background:var(--surface)}.main{padding:20px;display:grid;gap:20px}.panel{background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:var(--shadow)}.body{padding:18px}.small{font-size:.88rem;color:var(--muted)}.list{display:grid;gap:10px;max-height:320px;overflow:auto}.snap{padding:12px;background:var(--surface2);border:1px solid var(--border);border-radius:12px;cursor:pointer}.snap.active{outline:2px solid var(--pri)}.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:16px}.k{padding:18px}.num{font-size:1.75rem;font-weight:700;margin-top:4px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px}.pill{display:inline-block;padding:4px 8px;border-radius:999px;background:var(--off);margin:2px 6px 2px 0;font-size:.78rem}.up{color:var(--good);font-weight:600}.down{color:var(--bad);font-weight:600}.chg{color:var(--warn);font-weight:600}.code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.tbl th,.tbl td{padding:10px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;font-size:.92rem}.empty{padding:24px;color:var(--muted)}@media(max-width:980px){.wrap,.kpis,.grid{grid-template-columns:1fr}.side{border-right:none;border-bottom:1px solid var(--border)}}</style></head><body><header class="header"><strong>NetMapper V5</strong><button id="themeBtn">Theme</button></header><div class="wrap"><aside class="side"><div class="panel"><div class="body"><div><strong>Load files</strong></div><div class="small" style="margin:8px 0 12px">Load snapshots.db and an optional diff JSON.</div><input id="dbFile" type="file" accept=".db,.sqlite,.sqlite3,application/octet-stream"><div style="height:12px"></div><input id="diffFile" type="file" accept=".json,application/json"></div></div><div class="panel" style="margin-top:16px"><div class="body"><div><strong>Snapshots</strong></div><div id="snapshots" class="list" style="margin-top:12px"></div></div></div></aside><main class="main"><section class="kpis"><div class="panel k"><div class="small">Hosts</div><div id="kHosts" class="num">0</div></div><div class="panel k"><div class="small">Alive</div><div id="kAlive" class="num">0</div></div><div class="panel k"><div class="small">Roles</div><div id="kRoles" class="num">0</div></div><div class="panel k"><div class="small">Collector hits</div><div id="kCollector" class="num">0</div></div><div class="panel k"><div class="small">Diff changes</div><div id="kChanges" class="num">0</div></div></section><section class="grid"><div class="panel"><div class="body"><div><strong>Snapshot details</strong></div><div id="meta" class="empty">Load a database to begin.</div></div></div><div class="panel"><div class="body"><div><strong>Role summary</strong></div><div id="roles" class="empty">No data.</div></div></div></section><section class="panel"><div class="body"><div style="display:flex;justify-content:space-between;gap:12px;align-items:center;margin-bottom:12px"><strong>Hosts</strong><input id="search" type="search" placeholder="Filter by IP, hostname, role, port, collector" style="padding:12px;border-radius:12px;border:1px solid var(--border);background:var(--surface2);color:var(--text);width:min(380px,100%)"></div><div id="hosts" class="empty">No hosts.</div></div></section><section class="panel"><div class="body"><div><strong>Diff view</strong></div><div id="diff" class="empty">No diff loaded.</div></div></section></main></div><script src="https://cdnjs.cloudflare.com/ajax/libs/sql.js/1.10.3/sql-wasm.js"></script><script>const s={snapshots:[],hosts:new Map(),current:null,diff:null,theme:matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'};document.documentElement.setAttribute('data-theme',s.theme);document.getElementById('themeBtn').onclick=()=>{s.theme=s.theme==='dark'?'light':'dark';document.documentElement.setAttribute('data-theme',s.theme)};const $=i=>document.getElementById(i);const esc=v=>String(v??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));function renderSnaps(){const root=$('snapshots');if(!s.snapshots.length){root.innerHTML='<div class="empty">No snapshots found.</div>';return}root.innerHTML=s.snapshots.map(x=>`<button class="snap ${s.current===x.id?'active':''}" data-id="${x.id}"><div><strong>${esc(x.label||('Snapshot '+x.id))}</strong></div><div class="small">${esc(x.created_at)}</div><div class="small code">${esc(x.target_spec)}</div></button>`).join('');root.querySelectorAll('[data-id]').forEach(b=>b.onclick=()=>selectSnap(Number(b.dataset.id)))}function selectSnap(id){s.current=id;renderSnaps();const hosts=s.hosts.get(id)||[];$('kHosts').textContent=hosts.length;$('kAlive').textContent=hosts.filter(h=>h.alive).length;const roles=new Set(hosts.flatMap(h=>h.roles||[]));$('kRoles').textContent=roles.size;const collectorHits=hosts.filter(h=>Object.values(h.collector||{}).some(v=>v&&v.ok)).length;$('kCollector').textContent=collectorHits;const meta=s.snapshots.find(x=>x.id===id);$('meta').innerHTML=meta?`<div><strong>${esc(meta.label||('Snapshot '+meta.id))}</strong></div><div>${esc(meta.created_at)}</div><div class="code">${esc(meta.target_spec)}</div><div style="margin-top:8px">${esc(meta.notes||'')}</div>`:'<div class="empty">Missing metadata.</div>';const counts={};hosts.forEach(h=>(h.roles||[]).forEach(r=>counts[r]=(counts[r]||0)+1));$('roles').innerHTML=Object.keys(counts).length?Object.entries(counts).sort((a,b)=>b[1]-a[1]).map(([r,c])=>`<div style="display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--border)"><span>${esc(r)}</span><strong>${c}</strong></div>`).join(''):'<div class="empty">No roles.</div>';renderHosts()}function renderHosts(){const q=$('search').value.toLowerCase().trim();const hosts=(s.hosts.get(s.current)||[]).filter(h=>{const hay=[h.ip,h.hostname,(h.roles||[]).join(' '),(h.open_ports||[]).join(' '),JSON.stringify(h.collector||{})].join(' ').toLowerCase();return !q||hay.includes(q)});if(!hosts.length){$('hosts').innerHTML='<div class="empty">No matching hosts.</div>';return}$('hosts').innerHTML=`<div style="overflow:auto"><table class="tbl"><thead><tr><th>IP</th><th>Status</th><th>Hostname</th><th>OS</th><th>Roles</th><th>Ports</th><th>Collectors</th></tr></thead><tbody>${hosts.map(h=>{const c=Object.entries(h.collector||{}).map(([k,v])=>`<span class="pill">${esc(k)}:${v&&v.ok?'ok':'fail'}</span>`).join('');return `<tr><td class="code">${esc(h.ip)}</td><td>${h.alive?'<span class="up">Alive</span>':'<span class="down">Down</span>'}</td><td>${esc(h.hostname||'')}</td><td>${esc(h.os_guess||'unknown')}</td><td>${(h.roles||[]).map(r=>`<span class="pill">${esc(r)}</span>`).join('')}</td><td class="code">${esc((h.open_ports||[]).join(', '))}</td><td>${c}</td></tr>`}).join('')}</tbody></table></div>`}function renderDiff(){const d=s.diff;const total=(d?.added?.length||0)+(d?.removed?.length||0)+(d?.changed?.length||0);$('kChanges').textContent=total;if(!d){$('diff').innerHTML='<div class="empty">No diff loaded.</div>';return}let rows='';(d.added||[]).forEach(h=>rows+=`<tr><td><span class="up">Added</span></td><td class="code">${esc(h.ip)}</td><td>New host discovered</td></tr>`);(d.removed||[]).forEach(h=>rows+=`<tr><td><span class="down">Removed</span></td><td class="code">${esc(h.ip)}</td><td>Host missing from newer snapshot</td></tr>`);(d.changed||[]).forEach(c=>{const txt=Object.entries(c.changes).map(([k,v])=>`<div><strong>${esc(k)}</strong>: ${esc(JSON.stringify(v.old))} → ${esc(JSON.stringify(v.new))}</div>`).join('');rows+=`<tr><td><span class="chg">Changed</span></td><td class="code">${esc(c.ip)}</td><td>${txt}</td></tr>`});$('diff').innerHTML=`<div style="overflow:auto"><table class="tbl"><thead><tr><th>Type</th><th>IP</th><th>Details</th></tr></thead><tbody>${rows||'<tr><td colspan="3">No changes.</td></tr>'}</tbody></table></div>`}$('search').addEventListener('input',renderHosts);$('diffFile').addEventListener('change',async e=>{const f=e.target.files?.[0];if(!f)return;s.diff=JSON.parse(await f.text());renderDiff()});$('dbFile').addEventListener('change',async e=>{const f=e.target.files?.[0];if(!f)return;const SQL=await initSqlJs({locateFile:file=>`https://cdnjs.cloudflare.com/ajax/libs/sql.js/1.10.3/${file}`});const db=new SQL.Database(new Uint8Array(await f.arrayBuffer()));const rs=db.exec('SELECT id, created_at, label, target_spec, notes FROM snapshots ORDER BY id DESC');s.snapshots=[];s.hosts=new Map();if(rs[0])rs[0].values.forEach(r=>s.snapshots.push({id:r[0],created_at:r[1],label:r[2],target_spec:r[3],notes:r[4]}));for(const snap of s.snapshots){const q=db.exec(`SELECT ip, alive, hostname, os_guess, roles_json, open_ports_json, banners_json, latency_ms, collector_json FROM hosts WHERE snapshot_id=${snap.id} ORDER BY ip`);const hosts=[];if(q[0])q[0].values.forEach(r=>hosts.push({ip:r[0],alive:!!r[1],hostname:r[2],os_guess:r[3],roles:JSON.parse(r[4]||'[]'),open_ports:JSON.parse(r[5]||'[]'),banners:JSON.parse(r[6]||'{}'),latency_ms:r[7],collector:JSON.parse(r[8]||'{}')}));s.hosts.set(snap.id,hosts)}renderSnaps();if(s.snapshots[0])selectSnap(s.snapshots[0].id);renderDiff()});</script></body></html>'''
    path.write_text(html, encoding='utf-8')

def _map_to_itop_class(host):
    roles = set(host.get('roles', []))
    if 'printer' in roles:
        return 'Printer'
    if any(r in roles for r in ('switch', 'firewall', 'router', 'ups')):
        return 'NetworkDevice'
    return 'Server'

def _infer_os_family(os_guess):
    if os_guess == 'windows-ish':
        return 'Windows'
    if os_guess == 'linux-ish':
        return 'Linux'
    return ''

def _infer_networkdevicetype(roles):
    rs = set(roles)
    if 'firewall' in rs:
        return 'Firewall'
    if 'router' in rs:
        return 'Router'
    if 'switch' in rs:
        return 'Switch'
    if 'ups' in rs:
        return 'UPS'
    return 'Switch'

def _format_mac(val):
    if not val:
        return ''
    v = str(val).strip().lower().replace('-', ':')
    if v.startswith('0x') and len(v) == 14:
        return ':'.join(v[2:][i:i+2] for i in range(0, 12, 2))
    return v

def _extract_snmp_mac(host):
    snmp = host.get('collector', {}).get('snmp', {})
    if not snmp.get('ok'):
        return ''
    for oid, val in snmp.get('interface_macs', []):
        mac = _format_mac(val)
        if mac and mac != '00:00:00:00:00:00':
            return mac
    return ''

def _extract_snmp_mask(host):
    snmp = host.get('collector', {}).get('snmp', {})
    if not snmp.get('ok'):
        return ''
    masks = snmp.get('ip_masks', [])
    if masks:
        return str(masks[0][1]).strip()
    return ''

def _extract_snmp_speed(host):
    snmp = host.get('collector', {}).get('snmp', {})
    if not snmp.get('ok'):
        return ''
    for oid, val in snmp.get('interface_speeds', []):
        try:
            v = int(str(val).strip())
            if v > 0:
                return str(v)
        except Exception:
            pass
    return ''

def _extract_sysdescr(host):
    snmp = host.get('collector', {}).get('snmp', {})
    if snmp and snmp.get('ok'):
        return str(snmp.get('system', {}).get('1.3.6.1.2.1.1.1.0', '')).strip()
    return ''

def export_itop_csvs(outdir, hosts, org_name='Demo', location_name=None, brand_name=None, model_name=None):
    itop_dir = Path(outdir) / 'itop_import'
    itop_dir.mkdir(parents=True, exist_ok=True)
    schemas = {
        'Server': ['name', 'org_id->name', 'status', 'business_criticity', 'location_id->name', 'brand_id->name', 'model_id->name', 'serialnumber', 'asset_number', 'managementip', 'osfamily_id->name', 'osversion_id->name', 'cpu', 'ram', 'description'],
        'PC': ['name', 'org_id->name', 'status', 'business_criticity', 'location_id->name', 'brand_id->name', 'model_id->name', 'serialnumber', 'asset_number', 'osfamily_id->name', 'osversion_id->name', 'cpu', 'ram', 'type', 'description'],
        'Printer': ['name', 'org_id->name', 'status', 'business_criticity', 'location_id->name', 'brand_id->name', 'model_id->name', 'serialnumber', 'asset_number', 'description'],
        'NetworkDevice': ['name', 'org_id->name', 'status', 'business_criticity', 'location_id->name', 'brand_id->name', 'model_id->name', 'serialnumber', 'asset_number', 'managementip', 'networkdevicetype_id->name', 'ram', 'description'],
        'PhysicalInterface': ['name', 'connectableci_id->name', 'ipaddress', 'macaddress', 'ipgateway', 'ipmask', 'speed', 'comment'],
    }
    rows = {k: [] for k in schemas}
    for h in hosts:
        if not h.get('alive'):
            continue
        itop_class = _map_to_itop_class(h)
        name = h.get('hostname') or h['ip']
        ip = h['ip']
        roles = h.get('roles', [])
        os_g = h.get('os_guess', 'unknown')
        desc = '; '.join(roles + [f"ports: {','.join(map(str, h.get('open_ports', [])))}"])
        sysdescr = _extract_sysdescr(h)
        common = {
            'name': name,
            'org_id->name': org_name,
            'status': 'production',
            'business_criticity': 'low',
            'location_id->name': location_name or '',
            'brand_id->name': brand_name or '',
            'model_id->name': model_name or '',
            'serialnumber': '',
            'asset_number': '',
            'description': desc,
        }
        if itop_class == 'Server':
            row = dict(common)
            row['managementip'] = ip
            row['osfamily_id->name'] = _infer_os_family(os_g)
            row['osversion_id->name'] = ''
            row['cpu'] = ''
            row['ram'] = ''
            rows['Server'].append(row)
        elif itop_class == 'PC':
            row = dict(common)
            row['osfamily_id->name'] = _infer_os_family(os_g)
            row['osversion_id->name'] = ''
            row['cpu'] = ''
            row['ram'] = ''
            row['type'] = 'desktop'
            rows['PC'].append(row)
        elif itop_class == 'Printer':
            rows['Printer'].append(dict(common))
        elif itop_class == 'NetworkDevice':
            row = dict(common)
            row['managementip'] = ip
            row['networkdevicetype_id->name'] = _infer_networkdevicetype(roles)
            row['ram'] = ''
            rows['NetworkDevice'].append(row)
        iface = {
            'name': 'eth0',
            'connectableci_id->name': name,
            'ipaddress': ip,
            'macaddress': _extract_snmp_mac(h),
            'ipgateway': '',
            'ipmask': _extract_snmp_mask(h),
            'speed': _extract_snmp_speed(h),
            'comment': sysdescr,
        }
        rows['PhysicalInterface'].append(iface)
    for class_name, header in schemas.items():
        if not rows[class_name]:
            continue
        path = itop_dir / f'{class_name}.csv'
        with path.open('w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=header)
            w.writeheader()
            for row in rows[class_name]:
                w.writerow({k: row.get(k, '') for k in header})

def _prompt_creds(label, need_user=True, need_pass=True, allow_empty_pass=False):
    import getpass
    print(f'\n--- {label} credentials ---')
    user = None
    if need_user:
        user = input(f'Enter {label} username (or press Enter to skip {label.lower()}): ').strip()
        if not user:
            return None, None
    password = None
    if need_pass:
        try:
            password = getpass.getpass(f'Enter {label} password (or press Enter to {"skip" if allow_empty_pass else "abort"}): ')
        except Exception:
            password = input(f'Enter {label} password (or press Enter to {"skip" if allow_empty_pass else "abort"}): ')
        password = password.strip()
        if not password and not allow_empty_pass:
            return None, None
    return user, password

def run_scan(args):
    ips=[]
    for spec in args.targets: ips.extend(expand_target(spec))
    ips=sorted(set(ips), key=ip_to_int)
    ports=sorted(set(args.ports or COMMON_PORTS))
    # Interactive credential prompting for collectors
    if args.enable_ssh and not args.ssh_user:
        u, p = _prompt_creds('SSH', need_user=True, need_pass=True, allow_empty_pass=True)
        if u:
            args.ssh_user = u
            if p:
                args.ssh_pass = p
        else:
            args.enable_ssh = False
    if args.enable_ssh and args.ssh_user and not args.ssh_pass and not args.ssh_key:
        _, p = _prompt_creds('SSH', need_user=False, need_pass=True, allow_empty_pass=True)
        if p:
            args.ssh_pass = p
    if args.enable_winrm and (not args.winrm_user or not args.winrm_pass):
        u, p = _prompt_creds('WinRM', need_user=True, need_pass=True, allow_empty_pass=False)
        if u and p:
            args.winrm_user = u
            args.winrm_pass = p
        else:
            args.enable_winrm = False
    if args.enable_snmp:
        comm = args.snmp_community
        if not comm:
            comm = input('\n--- SNMP credentials ---\nEnter SNMP community string (or press Enter to use "public"): ').strip() or 'public'
        args.snmp_community = comm
    ssh_args = {'username': args.ssh_user, 'password': args.ssh_pass, 'key_file': args.ssh_key, 'timeout': args.ssh_timeout} if args.enable_ssh and args.ssh_user else None
    winrm_args = {'username': args.winrm_user, 'password': args.winrm_pass, 'ssl': args.winrm_ssl, 'port': args.winrm_port, 'timeout': args.winrm_timeout} if args.enable_winrm and args.winrm_user and args.winrm_pass else None
    snmp_args = {'community': args.snmp_community, 'port': args.snmp_port, 'timeout': args.snmp_timeout} if args.enable_snmp else None
    results=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs=[ex.submit(scan_host, ip, ports, args.ping_timeout, args.port_timeout, args.skip_ping, ssh_args, winrm_args, snmp_args) for ip in ips]
        for fut in concurrent.futures.as_completed(futs): results.append(fut.result())
    results.sort(key=lambda h: ip_to_int(h['ip']))
    conn=ensure_db(args.db)
    sid=save_snapshot(conn, args.label, ', '.join(args.targets), args.notes, results)
    snap=load_snapshot(conn, sid)
    outdir=Path(args.outdir); outdir.mkdir(parents=True, exist_ok=True)
    export_snapshot_json(outdir / f'snapshot-{sid}.json', snap)
    export_hosts_csv(outdir / f'snapshot-{sid}-hosts.csv', snap['hosts'])
    export_itop_csvs(outdir, snap['hosts'], args.itop_org, args.itop_location, args.itop_brand, args.itop_model)
    render_web_ui(outdir / 'netmapper-v5-ui.html')
    print(json.dumps({'snapshot_id': sid, 'hosts': len(results), 'alive': sum(1 for r in results if r['alive']), 'collector_hits': sum(1 for r in results if any(v.get('ok') for v in r.get('collector', {}).values() if isinstance(v, dict))), 'outdir': str(outdir)}, indent=2))

def run_diff(args):
    conn=ensure_db(args.db)
    old_obj=load_snapshot(conn, args.old); new_obj=load_snapshot(conn, args.new)
    diff=diff_snapshots(old_obj['hosts'], new_obj['hosts'])
    outdir=Path(args.outdir); outdir.mkdir(parents=True, exist_ok=True)
    export_diff_json(outdir / f'diff-{args.old}-to-{args.new}.json', diff)
    export_diff_csv(outdir / f'diff-{args.old}-to-{args.new}.csv', diff)
    render_web_ui(outdir / 'netmapper-v5-ui.html')
    print(json.dumps({'old': args.old, 'new': args.new, 'added': len(diff['added']), 'removed': len(diff['removed']), 'changed': len(diff['changed'])}, indent=2))

def run_list(args):
    conn=ensure_db(args.db)
    rows=conn.execute('SELECT id, created_at, COALESCE(label,""), target_spec, COALESCE(notes,"") FROM snapshots ORDER BY id DESC').fetchall()
    for r in rows: print(f'{r[0]:>4}  {r[1]}  {r[2]}  {r[3]}  {r[4]}')

def _menu_input(prompt, default=''):
    val = input(f'{prompt} [{default}]: ').strip()
    return val if val else default

def _menu_bool(prompt, default=True):
    suffix = 'Y/n' if default else 'y/N'
    val = input(f'{prompt} [{suffix}]: ').strip().lower()
    if not val:
        return default
    return val in ('y', 'yes', '1', 'true')

def run_menu():
    while True:
        print('\n' + '='*50)
        print('  NetMapper V5 - Menu')
        print('='*50)
        print('1. Run Scan')
        print('2. List Snapshots')
        print('3. Diff Snapshots')
        print('4. Quit')
        print('='*50)
        choice = input('Choice: ').strip()
        if choice == '1':
            args = types.SimpleNamespace()
            args.targets = [_menu_input('Target range', '192.168.100.1-192.168.109.253')]
            args.label = _menu_input('Label', 'Scan')
            args.db = _menu_input('Database file', 'snapshots.db')
            args.outdir = _menu_input('Output directory', '.')
            args.workers = int(_menu_input('Workers', '128'))
            args.skip_ping = _menu_bool('Skip ping (faster)', True)
            args.ports = None

            args.enable_snmp = _menu_bool('Enable SNMP', True)
            args.snmp_community = 'public'
            args.snmp_port = 161
            args.snmp_timeout = 5
            if args.enable_snmp:
                args.snmp_community = _menu_input('SNMP community', 'public')

            args.enable_ssh = _menu_bool('Enable SSH collector', False)
            args.ssh_user = None
            args.ssh_pass = None
            args.ssh_key = None
            args.ssh_timeout = 5
            if args.enable_ssh:
                u, p = _prompt_creds('SSH', need_user=True, need_pass=True, allow_empty_pass=True)
                args.ssh_user = u
                args.ssh_pass = p

            args.enable_winrm = _menu_bool('Enable WinRM collector', False)
            args.winrm_user = None
            args.winrm_pass = None
            args.winrm_ssl = False
            args.winrm_port = None
            args.winrm_timeout = 8
            if args.enable_winrm:
                u, p = _prompt_creds('WinRM', need_user=True, need_pass=True, allow_empty_pass=False)
                args.winrm_user = u
                args.winrm_pass = p

            args.itop_org = _menu_input('iTOP Organization', 'Demo')
            args.itop_location = _menu_input('iTOP Location', '')
            args.itop_brand = _menu_input('iTOP Brand', '')
            args.itop_model = _menu_input('iTOP Model', '')
            args.notes = ''
            try:
                run_scan(args)
            except KeyboardInterrupt:
                print('\nScan interrupted by user.')
            input('\nPress Enter to return to menu...')
        elif choice == '2':
            args = types.SimpleNamespace()
            args.db = _menu_input('Database file', 'snapshots.db')
            try:
                run_list(args)
            except Exception as e:
                print(f'Error: {e}')
            input('\nPress Enter to return to menu...')
        elif choice == '3':
            args = types.SimpleNamespace()
            args.db = _menu_input('Database file', 'snapshots.db')
            try:
                args.old = int(_menu_input('Old snapshot ID', ''))
                args.new = int(_menu_input('New snapshot ID', ''))
            except ValueError:
                print('Invalid snapshot ID.')
                input('\nPress Enter to return to menu...')
                continue
            args.outdir = _menu_input('Output directory', '.')
            try:
                run_diff(args)
            except Exception as e:
                print(f'Error: {e}')
            input('\nPress Enter to return to menu...')
        elif choice == '4':
            print('Goodbye.')
            break
        else:
            print('Invalid choice. Please enter 1-4.')

def main():
    p=argparse.ArgumentParser(description='NetMapper V5 - scanner with SSH and WinRM collectors, snapshots, diffs, and static web UI')
    sub=p.add_subparsers(dest='cmd')
    s=sub.add_parser('scan', help='Scan and save snapshot')
    s.add_argument('targets', nargs='+')
    s.add_argument('--db', default='snapshots.db')
    s.add_argument('--outdir', default='.')
    s.add_argument('--label', default='')
    s.add_argument('--notes', default='')
    s.add_argument('--workers', type=int, default=128)
    s.add_argument('--ping-timeout', type=int, default=800)
    s.add_argument('--port-timeout', type=float, default=0.5)
    s.add_argument('--skip-ping', action='store_true')
    s.add_argument('--ports', type=lambda x:[int(p) for p in x.split(',')], default=None)
    s.add_argument('--enable-ssh', action='store_true')
    s.add_argument('--ssh-user')
    s.add_argument('--ssh-pass')
    s.add_argument('--ssh-key')
    s.add_argument('--ssh-timeout', type=int, default=5)
    s.add_argument('--enable-winrm', action='store_true')
    s.add_argument('--winrm-user')
    s.add_argument('--winrm-pass')
    s.add_argument('--winrm-ssl', action='store_true')
    s.add_argument('--winrm-port', type=int)
    s.add_argument('--winrm-timeout', type=int, default=8)
    s.add_argument('--enable-snmp', action='store_true')
    s.add_argument('--snmp-community', default='public')
    s.add_argument('--snmp-port', type=int, default=161)
    s.add_argument('--snmp-timeout', type=int, default=5)
    s.add_argument('--itop-org', default='Demo')
    s.add_argument('--itop-location')
    s.add_argument('--itop-brand')
    s.add_argument('--itop-model')
    s.set_defaults(func=run_scan)
    d=sub.add_parser('diff', help='Diff two snapshots')
    d.add_argument('--db', default='snapshots.db')
    d.add_argument('--old', type=int, required=True)
    d.add_argument('--new', type=int, required=True)
    d.add_argument('--outdir', default='.')
    d.set_defaults(func=run_diff)
    l=sub.add_parser('list', help='List snapshots')
    l.add_argument('--db', default='snapshots.db')
    l.set_defaults(func=run_list)
    args=p.parse_args()
    if args.cmd is None:
        run_menu()
    else:
        args.func(args)
if __name__ == '__main__': main()
