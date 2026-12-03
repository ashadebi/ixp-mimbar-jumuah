import math
import os, re, sqlite3, subprocess, sys, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("MIMBAR_DATA", ROOT / "data")).resolve()
RRD_DIR = DATA / "rrd"
DB_PATH = DATA / "mimbar.sqlite3"
_collector_thread = None
_collector_lock = threading.Lock()

def init_rrd_dir():
    RRD_DIR.mkdir(parents=True, exist_ok=True)

def get_rrd_path(switch_id, port_id):
    init_rrd_dir()
    return RRD_DIR / f"port_{int(switch_id)}_{int(port_id)}.rrd"

def get_packet_rrd_path(switch_id, port_id):
    init_rrd_dir()
    return RRD_DIR / f"port_{int(switch_id)}_{int(port_id)}_packets.rrd"

def _one_year_rra():
    # 5m samples for 7d, 30m for 31d, 2h for 92d, 1d for 400d.
    return [
        "RRA:AVERAGE:0.5:1:2016",
        "RRA:AVERAGE:0.5:6:1488",
        "RRA:AVERAGE:0.5:24:1104",
        "RRA:AVERAGE:0.5:288:400",
        "RRA:MAX:0.5:1:2016",
        "RRA:MAX:0.5:6:1488",
        "RRA:MAX:0.5:24:1104",
        "RRA:MAX:0.5:288:400",
    ]

def ensure_rrd(switch_id, port_id):
    p = get_rrd_path(switch_id, port_id)
    if not p.exists():
        subprocess.run(
            [
                "rrdtool", "create", str(p),
                "--start", str(int(time.time()) - 300),
                "--step", "300",
                "DS:in:COUNTER:600:0:U",
                "DS:out:COUNTER:600:0:U",
                *_one_year_rra()
            ],
            check=True
        )
    return p

def ensure_packet_rrd(switch_id, port_id):
    p = get_packet_rrd_path(switch_id, port_id)
    if not p.exists():
        subprocess.run(
            [
                "rrdtool", "create", str(p),
                "--start", str(int(time.time()) - 300),
                "--step", "300",
                "DS:in_bcast:COUNTER:600:0:U",
                "DS:out_bcast:COUNTER:600:0:U",
                "DS:in_mcast:COUNTER:600:0:U",
                "DS:out_mcast:COUNTER:600:0:U",
                "DS:in_err:COUNTER:600:0:U",
                "DS:out_err:COUNTER:600:0:U",
                "DS:in_disc:COUNTER:600:0:U",
                "DS:out_disc:COUNTER:600:0:U",
                *_one_year_rra()
            ],
            check=True
        )
    return p

def update_packet_rrd(switch_id, port_id, vals, timestamp=None):
    ts = 'N' if timestamp is None else int(timestamp)
    names = ('in_bcast','out_bcast','in_mcast','out_mcast','in_err','out_err','in_disc','out_disc')
    def _v(k):
        v = vals.get(k)
        # None -> 'U' (unknown). Jangan tulis 0 pada DS COUNTER:
        # rrdtool mengira counter wrap -> spike.
        return 'U' if v is None else str(int(v))
    data = ':'.join(_v(k) for k in names)
    subprocess.run(["rrdtool", "update", str(ensure_packet_rrd(switch_id, port_id)), f"{ts}:{data}"], check=True)

def update_rrd(switch_id, port_id, bytes_in, bytes_out, timestamp=None):
    ts = 'N' if timestamp is None else int(timestamp)
    subprocess.run(
        ["rrdtool", "update", str(ensure_rrd(switch_id, port_id)), f"{ts}:{int(bytes_in)}:{int(bytes_out)}"],
        check=True
    )

def generate_graph_png(switch_id, port_id, start="-48h", end="now", title=None):
    p = ensure_rrd(switch_id, port_id)
    t = title if title else f'Utilisasi Port {port_id}'
    args = [
        "rrdtool", "graph", "-",
        "--start", str(start), "--end", str(end),
        "--title", str(t)[:80],
        "--vertical-label", "bps",
        "--width", "600", "--height", "200",
        f"DEF:i={p}:in:AVERAGE",
        f"DEF:o={p}:out:AVERAGE",
        "CDEF:in_bps=i,8,*",
        "CDEF:out_bps=o,8,*",
        "CDEF:upload_bps_neg=out_bps,-1,*",
        "AREA:in_bps#16A34A:Download",
        "GPRINT:in_bps:LAST:  Cur\\: %6.2lf %sbps",
        "GPRINT:in_bps:AVERAGE:Avg\\: %6.2lf %sbps",
        "GPRINT:in_bps:MAX:Max\\: %6.2lf %sbps\\n",
        "AREA:upload_bps_neg#2563EB:Upload  ",
        "GPRINT:out_bps:LAST:  Cur\\: %6.2lf %sbps",
        "GPRINT:out_bps:AVERAGE:Avg\\: %6.2lf %sbps",
        "GPRINT:out_bps:MAX:Max\\: %6.2lf %sbps\\n",
        "HRULE:0#64748B"
    ]
    return subprocess.run(args, capture_output=True, check=True).stdout

def generate_packet_graph_png(switch_id, port_id, start="-48h", end="now", title=None):
    p = ensure_packet_rrd(switch_id, port_id)
    t = title if title else f'Packet Port {port_id}'
    args = [
        "rrdtool", "graph", "-",
        "--start", str(start), "--end", str(end),
        "--title", str(t)[:80],
        "--vertical-label", "pps",
        "--width", "600", "--height", "200",
        f"DEF:ib={p}:in_bcast:AVERAGE", f"DEF:ob={p}:out_bcast:AVERAGE",
        f"DEF:im={p}:in_mcast:AVERAGE", f"DEF:om={p}:out_mcast:AVERAGE",
        f"DEF:ie={p}:in_err:AVERAGE", f"DEF:oe={p}:out_err:AVERAGE",
        f"DEF:id={p}:in_disc:AVERAGE", f"DEF:od={p}:out_disc:AVERAGE",
        "CDEF:ob_neg=ob,-1,*", "CDEF:om_neg=om,-1,*", "CDEF:oe_neg=oe,-1,*", "CDEF:od_neg=od,-1,*",
        "AREA:ib#F97316:In broadcast ", "GPRINT:ib:LAST: Cur\\: %6.2lf %spps", "GPRINT:ib:MAX: Max\\: %6.2lf %spps\\n",
        "STACK:im#A855F7:In multicast ", "GPRINT:im:LAST: Cur\\: %6.2lf %spps", "GPRINT:im:MAX: Max\\: %6.2lf %spps\\n",
        "LINE1:ie#DC2626:In errors    ", "GPRINT:ie:LAST: Cur\\: %6.2lf %spps", "GPRINT:ie:MAX: Max\\: %6.2lf %spps\\n",
        "LINE1:id#64748B:In discards  ", "GPRINT:id:LAST: Cur\\: %6.2lf %spps", "GPRINT:id:MAX: Max\\: %6.2lf %spps\\n",
        "AREA:ob_neg#FDBA74:Out broadcast", "GPRINT:ob:LAST: Cur\\: %6.2lf %spps", "GPRINT:ob:MAX: Max\\: %6.2lf %spps\\n",
        "STACK:om_neg#C084FC:Out multicast", "GPRINT:om:LAST: Cur\\: %6.2lf %spps", "GPRINT:om:MAX: Max\\: %6.2lf %spps\\n",
        "LINE1:oe_neg#EF4444:Out errors   ", "GPRINT:oe:LAST: Cur\\: %6.2lf %spps", "GPRINT:oe:MAX: Max\\: %6.2lf %spps\\n",
        "LINE1:od_neg#94A3B8:Out discards ", "GPRINT:od:LAST: Cur\\: %6.2lf %spps", "GPRINT:od:MAX: Max\\: %6.2lf %spps\\n",
        "HRULE:0#64748B"
    ]
    return subprocess.run(args, capture_output=True, check=True).stdout

def fetch_rrd_data(switch_id, port_id, start="-48h"):
    p = ensure_rrd(switch_id, port_id)
    out = subprocess.run(["rrdtool", "fetch", str(p), "AVERAGE", "--start", start, "--end", "now"], capture_output=True, text=True, check=True).stdout
    result = []
    for line in out.splitlines()[2:]:
        m = re.match(r"\s*(\d+):\s+(\S+)\s+(\S+)", line)
        if not m:
            continue
        def val(x):
            try:
                v = float(x)
                return round(v * 8, 2) if math.isfinite(v) else None
            except ValueError:
                return None
        result.append({'timestamp': int(m[1]), 'in_bps': val(m[2]), 'out_bps': val(m[3])})
    return result

def fetch_packet_last(switch_id, port_id):
    """Last broadcast+multicast pps values for non-unicast sorting. None if no data."""
    p = get_packet_rrd_path(switch_id, port_id)
    if not p.exists():
        return None
    out = subprocess.run(["rrdtool", "fetch", str(p), "AVERAGE", "--start", "-15m", "--end", "now"],
                         capture_output=True, text=True, check=True).stdout
    # DS order: in_bcast out_bcast in_mcast out_mcast in_err out_err in_disc out_disc
    def clean(x):
        try:
            v = float(x)
            return v if math.isfinite(v) else 0.0
        except ValueError:
            return 0.0
    last = None
    for line in out.splitlines()[2:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        vals = [clean(x) for x in parts[1:9]]
        last = vals[:4]  # chronological; final = most recent
    if not last:
        return None
    return {'in_bcast': last[0], 'out_bcast': last[1], 'in_mcast': last[2], 'out_mcast': last[3],
            'total': round(sum(last), 2)}

def _inventory():
    if not DB_PATH.exists():
        return []
    with sqlite3.connect(DB_PATH, timeout=10) as c:
        c.row_factory = sqlite3.Row
        return [dict(x) for x in c.execute("SELECT s.id switch_id, s.ip, s.community, p.id port_id, p.port_number FROM switches s JOIN ports p ON p.switch_id=s.id JOIN stats_public_ports spp ON spp.port_id=p.id AND spp.enabled=1")]

def _values(stdout):
    vals = []
    for line in stdout.splitlines():
        m = re.search(r"(?:Counter32|Counter64|INTEGER|Gauge32):\s*(\d+)\s*$", line)
        if m:
            vals.append(int(m[1]))
    return vals

# --- OID tree untuk bulkwalk (tanpa instance). Satu walk per tree mencakup semua port switch. ---
_TREES = {
    # Primary: 64-bit HC counters (IF-MIB ifXTable)
    'hc_in_oct':    '1.3.6.1.2.1.31.1.1.1.6',   # ifHCInOctets
    'hc_out_oct':   '1.3.6.1.2.1.31.1.1.1.10',  # ifHCOutOctets
    'hc_in_bcast':  '1.3.6.1.2.1.31.1.1.1.9',   # ifHCInBroadcastPkts
    'hc_out_bcast': '1.3.6.1.2.1.31.1.1.1.13',  # ifHCOutBroadcastPkts
    'hc_in_mcast':  '1.3.6.1.2.1.31.1.1.1.8',   # ifHCInMulticastPkts
    'hc_out_mcast': '1.3.6.1.2.1.31.1.1.1.12',  # ifHCOutMulticastPkts
    # Error/discard counters (IF-MIB, umum didukung perangkat)
    'in_err':   '1.3.6.1.2.1.2.2.1.14',  # ifInErrors
    'out_err':  '1.3.6.1.2.1.2.2.1.20',  # ifOutErrors
    'in_disc':  '1.3.6.1.2.1.2.2.1.13',  # ifInDiscards
    'out_disc': '1.3.6.1.2.1.2.2.1.19',  # ifOutDiscards
    # Legacy fallback bila HC tidak tersedia di perangkat
    'in_oct':     '1.3.6.1.2.1.2.2.1.10',  # ifInOctets
    'out_oct':    '1.3.6.1.2.1.2.2.1.16',  # ifOutOctets
    'in_nucast':  '1.3.6.1.2.1.2.2.1.12',  # ifInNUcastPkts (fallback bcast/mcast)
    'out_nucast': '1.3.6.1.2.1.2.2.1.18',  # ifOutNUcastPkts (fallback bcast/mcast)
}

def _walk_tree(sw_ip, community, oid, timeout=60):
    """snmpbulkwalk satu OID tree -> {ifindex: int}. Satu walk mencakup semua port switch."""
    try:
        z = subprocess.run(
            ["snmpbulkwalk", "-v2c", "-c", community, "-t", "3", "-r", "2",
             "-Oqn", sw_ip, oid],
            capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        print(f"snmpbulkwalk gagal oid={oid}: {e}", file=sys.stderr)
        return {}
    vals = {}
    prefix = oid.strip('.')
    for line in z.stdout.splitlines():
        m = re.match(r"^\.?([\d.]+)\s*(?:=\s*)?(?:[A-Za-z0-9]+:\s*)?(\d+)\s*$", line.strip())
        if not m:
            continue
        full, value = m.group(1), int(m.group(2))
        if not full.startswith(prefix + "."):
            continue
        ifindex = full[len(prefix) + 1:]
        if not ifindex.isdigit():
            continue
        vals[int(ifindex)] = value
    return vals

def _ifindex_map(sw_ip, community, ports):
    """Petakan port -> ifindex. Return {ifindex: port_dict}."""
    need_walk = any(not str(p['port_number']).isdigit() for p in ports)
    name_map = {}
    if need_walk:
        try:
            z = subprocess.run(
                ["snmpwalk", "-v2c", "-c", community, "-t", "3", "-r", "1",
                 sw_ip, ".1.3.6.1.2.1.31.1.1.1.1"],
                capture_output=True, text=True, timeout=60)
            for line in z.stdout.splitlines():
                m = re.search(r'(?:iso\.3|1)\.6\.1\.2\.1\.31\.1\.1\.1\.1\.(\d+)\s*=\s*(.+)$', line)
                if m:
                    idx = int(m.group(1))
                    raw = m.group(2).strip().strip('"')
                    if 'STRING:' in raw:
                        raw = raw.split('STRING:', 1)[1].strip().strip('"')
                    name_map[raw] = idx
        except Exception as e:
            print(f"SNMP walk ifName gagal: {e}", file=sys.stderr)
    pmap = {}
    for x in ports:
        pn = str(x['port_number']).strip()
        n = int(pn) if pn.isdigit() else name_map.get(pn)
        if n:
            pmap[n] = x
    return pmap

def poll_snmp_once():
    items = _inventory()
    if not items:
        return
    by_switch = {}
    for x in items:
        by_switch.setdefault(x['switch_id'], []).append(x)
    for sw_id, ports in by_switch.items():
        sw_ip = ports[0]['ip']
        comm = ports[0]['community']
        pmap = _ifindex_map(sw_ip, comm, ports)
        if not pmap:
            continue
        # Satu bulkwalk per OID tree mencakup semua port switch ini
        # (jauh lebih ringan daripada snmpget per-port).
        T = {k: _walk_tree(sw_ip, comm, oid) for k, oid in _TREES.items()}
        for ifindex, x in pmap.items():
            try:
                # --- bytes (grafik bps): HC dulu, fallback legacy per-port ---
                bi = T['hc_in_oct'].get(ifindex, T['in_oct'].get(ifindex))
                bo = T['hc_out_oct'].get(ifindex, T['out_oct'].get(ifindex))
                if bi is not None and bo is not None:
                    update_rrd(x['switch_id'], x['port_id'], bi, bo)
                # --- packets (grafik pps): broadcast/multicast/errors/discards terpisah ---
                in_b = T['hc_in_bcast'].get(ifindex)
                in_m = T['hc_in_mcast'].get(ifindex)
                out_b = T['hc_out_bcast'].get(ifindex)
                out_m = T['hc_out_mcast'].get(ifindex)
                if in_b is None and in_m is None:
                    # Fallback: ifInNUcastPkts = broadcast+multicast gabungan.
                    # Taruh di in_bcast, in_mcast = unknown (None -> 'U').
                    # JANGAN isi keduanya dengan nilai yang sama (double-count).
                    in_b = T['in_nucast'].get(ifindex)
                if out_b is None and out_m is None:
                    out_b = T['out_nucast'].get(ifindex)
                pkt = {
                    'in_bcast': in_b, 'out_bcast': out_b,
                    'in_mcast': in_m, 'out_mcast': out_m,
                    'in_err': T['in_err'].get(ifindex),
                    'out_err': T['out_err'].get(ifindex),
                    'in_disc': T['in_disc'].get(ifindex),
                    'out_disc': T['out_disc'].get(ifindex),
                }
                if any(v is not None for v in pkt.values()):
                    update_packet_rrd(x['switch_id'], x['port_id'], pkt)
            except Exception as e:
                print(f"RRD poll gagal switch={x['switch_id']} port={x['port_id']}: {e}", file=sys.stderr)

def start_background_collector(interval_sec=300):
    global _collector_thread
    with _collector_lock:
        if _collector_thread is not None and _collector_thread.is_alive():
            return False
        def loop():
            while True:
                poll_snmp_once()
                time.sleep(interval_sec)
        _collector_thread = threading.Thread(target=loop, name='rrd-collector', daemon=True)
        _collector_thread.start()
        return True

def generate_aggregate_graph_png(port_refs, start="-48h", end="now", title="Agregat Traffic"):
    refs = []
    for switch_id, port_id in port_refs:
        path = get_rrd_path(switch_id, port_id)
        if path.exists():
            refs.append((int(switch_id), int(port_id), path))
    if not refs:
        raise FileNotFoundError('Data RRD agregat belum tersedia')
    args = ["rrdtool", "graph", "-", "--start", str(start), "--end", str(end), "--title", str(title)[:80], "--vertical-label", "Mbps", "--width", "800", "--height", "240"]
    in_names = []; out_names = []
    for idx, (_, _, path) in enumerate(refs):
        i = f"i{idx}"; o = f"o{idx}"; in_names.append(i); out_names.append(o)
        args += [f"DEF:{i}={path}:in:AVERAGE", f"DEF:{o}={path}:out:AVERAGE"]
    if len(in_names) > 1:
        in_expr = in_names[0] + ''.join(',' + x + ',+' for x in in_names[1:])
        out_expr = out_names[0] + ''.join(',' + x + ',+' for x in out_names[1:])
    else:
        in_expr = in_names[0]
        out_expr = out_names[0]
    args += [
        f"CDEF:isum_bps={in_expr},8,*",
        f"CDEF:osum_bps={out_expr},8,*",
        "CDEF:upload_bps_neg=osum_bps,-1,*",
        "AREA:isum_bps#16A34A:Download",
        "GPRINT:isum_bps:LAST:  Cur\\: %6.2lf %sbps",
        "GPRINT:isum_bps:AVERAGE:Avg\\: %6.2lf %sbps",
        "GPRINT:isum_bps:MAX:Max\\: %6.2lf %sbps\\n",
        "AREA:upload_bps_neg#2563EB:Upload  ",
        "GPRINT:osum_bps:LAST:  Cur\\: %6.2lf %sbps",
        "GPRINT:osum_bps:AVERAGE:Avg\\: %6.2lf %sbps",
        "GPRINT:osum_bps:MAX:Max\\: %6.2lf %sbps\\n",
        "HRULE:0#64748B"
    ]
    return subprocess.run(args, capture_output=True, check=True).stdout
