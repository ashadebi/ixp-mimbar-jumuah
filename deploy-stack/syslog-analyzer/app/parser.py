import re, time, datetime

RFC3164=re.compile(r'^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+(?P<msg>.*)$')

# Huawei VRP: <188>Nov 16 2026 08:26:16 sw-mmr-omadata %%01FEI/4/hwPortSecRcv...(...)
# Bedakan dari RFC3164: ada tahun 4 digit setelah tanggal, lalu jam.
HUAWEI=re.compile(r'^(?:<(?P<pri>\d{1,3})>)?(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<year>\d{4})\s+(?P<hh>\d\d):(?P<mi>\d\d):(?P<ss>\d\d)\s+(?P<host>\S+)\s+(?P<msg>.*)$')

# Facility/nama modul Huawei: %%01FEI/4/  -> nama=FEI, severity=4
HUAWEI_SEV=re.compile(r'%%\d+(?P<fac>[A-Z][A-Z0-9_]*)/(?P<sev>[0-8])/')

# ISO 8601 lokal: <190>2026-11-17 11:11:29.90 hostname <INFO> ...
ISO_TS=re.compile(r'^(?:<(?P<pri>\d{1,3})>)?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<msg>.*)$')
RFC5424=re.compile(r'^<(?P<pri>\d{1,3})>(?P<ver>\d+)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<proc>\S+)\s+(?P<msgid>\S+)\s+(?:\S+\s+)?(?P<msg>.*)$')
MAC=re.compile(r'(?i)([0-9a-f]{2}(?:[:.-][0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})')
IFACE=re.compile(r'\b(Gi\d+(?:/\d+)*|Te\d+(?:/\d+)*|Fa\d+(?:/\d+)*|Eth\d+(?:/\d+)*|Po\d+|xe-\d+/\d+/\d+|ge-\d+/\d+/\d+|et-\d+/\d+/\d+|ethernet\d+|GigabitEthernet\d+(?:/\d+)*|TenGigabitEthernet\d+(?:/\d+)*)\b', re.IGNORECASE)
IFACE_FALLBACK=re.compile(r'(?i)\b(?:interface|port|if|on)\s+([A-Za-z]+[0-9]+[A-Za-z0-9/_.:-]+)')

MONTH={m:i+1 for i,m in enumerate(['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'])}

def norm_mac(m):
 s=re.sub(r'[^0-9A-Fa-f]','',m or '').upper()
 return ':'.join(s[i:i+2] for i in range(0,12,2)) if len(s)>=12 else None

def parse_ts_3164(ts, now=None):
 now=now or time.time(); y=datetime.datetime.fromtimestamp(now).year
 try: return datetime.datetime.strptime(f'{y} {ts}','%Y %b %d %H:%M:%S').timestamp()
 except Exception: return now

def parse_ts_huawei(mon, day, year, hh, mi, ss, now=None):
 """Huawei mengirim waktu LOKAL switch (WIB). Simpan sebagai epoch UTC."""
 try:
  dt=datetime.datetime(int(year),MONTH.get(mon,1),int(day),int(hh),int(mi),int(ss))
  return dt.timestamp()
 except Exception:
  return now or time.time()

def detect_vendor(raw, msg, host):
 """Tentukan vendor dari pola pesan, bukan MAC (log switch tak punya MAC)."""
 h=(host or '').lower(); m=(msg or '').lower(); r=(raw or '').lower()

 # --- Extreme / Brocade (SLX, VDX, MLX) ---
 # raslogd, msgid@NNNN (RFC5424 structured data), SPX-/RASLOG-, "Brocade"
 if 'raslogd' in m or 'msgid@' in r or 'seqnum@' in r:
  return 'Extreme'
 if re.search(r'\b(spx|raslog|dcm|fru|mp-)[- ]', m): return 'Extreme'
 if 'extreme' in m or 'exos' in m or re.search(r'\b(slx|vdx|mlx)\b', m): return 'Extreme'

 # --- Huawei VRP ---
 if '%%01' in m or re.search(r'%%\d+[A-Z]', m) or 'hw' == m[:2]: return 'Huawei'

 # --- Juniper (Junos) / FreeBSD-based ---
 if 'junos' in m or re.search(r'\b(mgd|chassisd|rpd|dcd|pfed|ifl_pfestat|newsyslog)\b', m): return 'Juniper'
 if re.search(r'\b(kernel|syslogd)\[', m) or '/kernel:' in m: return 'Juniper'

 # --- Cisco NX-OS ---
 if 'nxos' in m or '%vshd-' in m or '%licmgr-' in m or '%authpriv-' in m: return 'Cisco'
 if 'nx-' in h or 'n9k' in h or 'n3k' in h: return 'Cisco'

 # --- Cisco IOS ---
 if re.search(r'%\w+-[0-9]-', m): return 'Cisco'

 # --- Edgecore ---
 if 'sta tc' in m or 'snmp: sta' in m or 'bridge ' in m: return 'Edgecore'

 return 'Unknown'

def parse(raw, source_ip=''):
 raw=(raw or '')[:4096].replace('\x00','')
 now=time.time(); pri=None; host=source_ip; msg=raw; ts=now; sev=None

 # 1. Huawei dulu (header-nya mirip RFC3164 tapi ada tahun)
 m=HUAWEI.match(raw)
 if m:
  pri=int(m.group('pri')) if m.group('pri') else None
  host=m.group('host'); msg=m.group('msg')
  ts=parse_ts_huawei(m.group('mon'),m.group('day'),m.group('year'),
                     m.group('hh'),m.group('mi'),m.group('ss'), now)
  ms=HUAWEI_SEV.search(msg)
  if ms: sev=int(ms.group('sev'))
  elif pri is not None: sev=pri & 7
 else:
  # 2. RFC5424
  m=RFC5424.match(raw)
  if m:
   pri=int(m.group('pri')); host=m.group('host') if m.group('host')!='-' else source_ip; msg=m.group('msg')
   try: ts=datetime.datetime.fromisoformat(m.group('ts').replace('Z','+00:00')).timestamp()
   except Exception: ts=now
   sev=pri & 7
  else:
   # 3. RFC3164
   m=RFC3164.match(raw)
   if m:
    pri=int(m.group('pri') or 13); host=m.group('host'); msg=m.group('msg')
    ts=parse_ts_3164(m.group('ts'), now); sev=pri & 7
   else:
    # 3b. ISO 8601 lokal (Brocade/Extreme EXOS, Huawei syslog lokal)
    m=ISO_TS.match(raw)
    if m:
     pri=int(m.group('pri')) if m.group('pri') else None
     host=m.group('host'); msg=m.group('msg')
     if pri is not None: sev=pri & 7
     try:
      t=m.group('ts').replace(' ','T')
      ts=datetime.datetime.fromisoformat(t.replace('Z','+00:00')).timestamp()
     except Exception:
      ts=now
    else:
     # 4. fallback: ada <pri> saja
     mp=re.match(r'^<(\d{1,3})>', raw)
     if mp:
      pri=int(mp.group(1)); sev=pri & 7; msg=raw[mp.end():]

 if sev is None and pri is not None: sev=pri & 7

 mm=MAC.search(msg); im=IFACE.search(msg)
 iface=im.group(1) if im else None
 if not iface:
  im2=IFACE_FALLBACK.search(msg)
  if im2: iface=im2.group(1)

 vendor=detect_vendor(raw,msg,host)

 return {'ts':ts,'pri':pri,'severity':sev,'host':host,'message':msg[:3000],
         'raw':raw,'mac':norm_mac(mm.group(1)) if mm else None,
         'interface':iface,'vendor':vendor}
