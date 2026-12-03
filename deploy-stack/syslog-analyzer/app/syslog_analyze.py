#!/usr/bin/env python3
"""Analisa mandiri event syslog IXP — tanpa AI, tanpa jaringan.

Membaca database analyzer (tabel logs + events) dan, bila tersedia,
database dashboard (tabel switches + ports) lalu mencetak kemungkinan
penyebab tiap event berdasarkan ATURAN TETAP: pola frekuensi, rentang
waktu, kata kunci pesan, dan korelasi port/switch.

Bukan diagnosis pasti — daftar kemungkinan yang diurutkan berdasarkan
seberapa cocok pola yang teramati, beserta perintah pengecekan untuk
memastikannya.

Pemakaian di dalam container syslog-analyzer (ruangkendali):
    docker exec syslog-analyzer python3 /app/app/syslog_analyze.py
    docker exec syslog-analyzer python3 /app/app/syslog_analyze.py --event 6
    docker exec syslog-analyzer python3 /app/app/syslog_analyze.py --json

Pemakaian lokal (butuh salinan DB):
    python3 syslog_analyze.py --db syslog.sqlite3 [--dashboard-db mimbar.sqlite3]

Analisa broadcast per port (butuh snmpwalk + community dari DB dashboard;
JALANKAN DI DALAM container arouterserver-dashboard, bukan syslog-analyzer):
    docker exec arouterserver-dashboard python3 /app/app/syslog_analyze.py --broadcast [--switch 192.168.11.11] [--seconds 60]
    Mengambil counter ifHCIn/OutBroadcastPkts dua kali (jeda --seconds),
    menghitung broadcast pps per port, dan memberi peringkat + flag.
"""
import argparse
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Aturan penyebab per tipe event.
# Setiap penyebab: judul, penjelasan, perintah cek, dan fungsi kecocokan
# (menerima sinyal pola, mengembalikan 0..3: 0 tidak cocok, 3 paling cocok).
# ---------------------------------------------------------------------------

def _f(condition, score=3):
    return score if condition else 0


CAUSES = {
    "stp": [
        ("Link flap di salah satu port domain STP",
         "Satu atau lebih port di jaringan STP naik-turun berulang. Setiap "
         "perubahan status memicu TCN yang menyebar ke seluruh domain, dan "
         "switch ini mencatatnya di port root/uplink.",
         "Cek dot1dStpPortForwardTransitions per port (SNMP BRIDGE-MIB) — "
         "port dengan counter naik cepat adalah pelakunya; cek juga "
         "ifOperStatus + error counter port itu.",
         lambda s: _f(s["sustained"] or s["burst"], 3) or _f(s["count"] >= 10, 2)),
        ("Member LAG / trunk flap",
         "Salah satu member dari trunk/LAG putus-sambung, sehingga STP "
         "melihat trunk berubah state meski trunk-nya sendiri tetap up.",
         "Cek ifOperStatus tiap member LAG dan LACP state; cek log "
         "link up/down di waktu yang sama.",
         lambda s: _f("trunk" in s["msg"] or "lag" in s["msg"], 3)
         or _f(s["burst"], 1)),
        ("Root bridge berubah / prioritas diubah",
         "Bridge dengan prioritas lebih rendah muncul (atau root mati), "
         "sehingga seluruh domain menghitung ulang spanning tree.",
         "Bandingkan dot1dStpDesignatedRoot sekarang dengan baseline; "
         "cek bridge mana yang memegang prioritas 0.",
         lambda s: _f(s["count"] < 20, 2) or _f(s["burst"], 1)),
        ("Perangkat / switch baru bergabung ke STP",
         "Perangkat baru dicolok ke jaringan dan ikut STP, memicu "
         "topology change sekali saat pertama terhubung.",
         "Cek FDB / MAC table untuk MAC yang baru muncul di waktu "
         "kejadian; cek port yang baru up.",
         lambda s: _f(s["single"] or s["count"] < 5, 3) or _f(s["count"] < 20, 1)),
        ("BPDU dari bridge yang tidak dikenal",
         "Ada bridge di jaringan yang bukan bagian dari inventory — "
         "bisa switch baru, bisa perangkat member yang STP-nya aktif.",
         "Cek OUI dari bridge MAC di pesan (mis. lewat tabel vendor); "
         "cocokkan dengan inventory switch.",
         lambda s: _f("bridge" in s["msg"] and not s["bridge_known"], 2)),
        ("BPDU filter / BPDU guard tidak sesuai setting",
         "Port member yang menerima BPDU (switch member dengan STP "
         "aktif, atau perangkat yang mengirim BPDU) memicu topology "
         "change. BPDU filter/guard yang tidak sesuai setting membuat "
         "BPDU liar masuk ke domain STP atau sebaliknya BPDU sah "
         "terblokir.",
         "Cek konfigurasi bpdu-filter / bpdu-guard per port; cek port "
         "mana yang menerima BPDU dari luar inventory.",
         lambda s: _f("bpdu" in s["msg"], 3) or _f(s["sustained"], 2)
         or _f(s["burst"], 2)),
    ],
    "crc_errors": [
        ("Port-security violation — BUKAN CRC fisik",
         "Alarm hwPortSec berarti ada MAC yang melanggar kebijakan "
         "port-security (MAC ilegal masuk / MAC bergerak). Polanya "
         "berulang karena sumbernya terus mencoba.",
         "Cek MAC yang ditolak di log mentah; cek tabel port-security "
         "switch; pastikan MAC member sudah terdaftar.",
         lambda s: _f("portsec" in s["msg"] or "illegal" in s["msg"]
                     or "insecure" in s["msg"], 3)),
        ("MAC-address-limit (1 MAC) terlampaui",
         "Port ini hanya mengizinkan 1 MAC address. MAC kedua yang "
         "muncul — perangkat kedua di balik port, VM, atau perangkat "
         "yang MAC-nya berubah — langsung memicu alarm dan paketnya "
         "ditolak (restrict).",
         "Cek MAC yang ditolak di log mentah; cek perangkat di balik "
         "port (switch kecil / VM / AP); daftarkan MAC sah bila perlu.",
         lambda s: _f("portsec" in s["msg"] or "illegal" in s["msg"]
                     or "insecure" in s["msg"], 3)),
        ("Duplex / speed mismatch",
         "Kedua ujung link tidak sepakat soal speed/duplex.",
         "Cek negosiasi speed/duplex di kedua ujung; samakan setting.",
         lambda s: _f(s["count"] >= 5, 1)),
    ],
    "qos_drop": [
        ("Congestion — burst trafik melebihi bandwidth port",
         "Trafik sesaat melampaui kapasitas port sehingga antrean QoS "
         "membuang paket. Paling umum di uplink saat jam sibuk.",
         "Cek grafik trafik port di jam kejadian (95th percentile); "
         "cek top talker saat itu.",
         lambda s: _f(s["burst"] or s["sustained"], 3)),
        ("Policer / shaper memotong trafik",
         "Ada policer yang sengaja membuang paket di atas rate tertentu.",
         "Cek konfigurasi policer di port; bandingkan rate dengan "
         "kontrak member.",
         lambda s: _f(s["sustained"], 2)),
        ("Broadcast-limit / storm-control memotong trafik",
         "Broadcast melewati batas yang dikonfigurasi di port "
         "(broadcast-limit / storm-control), sehingga switch membuang "
         "paket berlebih.",
         "Cek konfigurasi storm-control / broadcast-limit di port; cek "
         "rate broadcast saat kejadian (SNMP ifHCInBroadcastPkts).",
         lambda s: _f(s["count"] >= 5, 2) or _f(s["sustained"], 2)
         or _f(s["burst"], 2)),
        ("Oversubscription uplink",
         "Total trafik member melebihi kapasitas uplink secara kronis.",
         "Cek utilisasi uplink 24 jam; pertimbangkan upgrade kapasitas.",
         lambda s: _f(s["count"] >= 100, 2)),
    ],
    "reboot_config": [
        ("Perubahan konfigurasi oleh admin",
         "Ada yang menyimpan / mengubah konfigurasi (CLI, SNMP, atau NMS).",
         "Cek AAA log: siapa login dan perintah apa yang dijalankan.",
         lambda s: _f("cfg" in s["msg"] or "config" in s["msg"], 3)
         or _f(s["single"], 2)),
        ("Perangkat reboot (power / crash / upgrade)",
         "Switch restart: mati listrik, crash, atau upgrade firmware.",
         "Cek uptime switch dan log boot; cek UPS / power.",
         lambda s: _f("reboot" in s["msg"] or "restart" in s["msg"], 2)
         or _f(s["single"], 1)),
    ],
    "link_down": [
        ("Peer reboot / mati",
         "Perangkat di ujung lain restart atau mati.",
         "Cek status peer; cek log reboot peer.",
         lambda s: _f(s["single"], 2)),
        ("Port di-disable proteksi (BPDU guard / loop-protect / "
         "storm-control)",
         "Port dimatikan oleh fitur proteksi switch lalu kembali up — "
         "mis. BPDU guard menerima BPDU di port edge, atau "
         "storm-control menutup port saat trafik melewati batas.",
         "Cek log errdisable + konfigurasi proteksi port; cek BPDU "
         "guard di port tersebut.",
         lambda s: _f(s["count"] >= 2, 2)),
        ("Port flap berulang",
         "Link naik-turun cepat berulang — negosiasi speed/duplex "
         "gagal, atau peer admin up/down berulang.",
         "Cek flap counter + error counter port; cek konfigurasi "
         "speed/duplex kedua ujung; cek log admin peer.",
         lambda s: _f(s["burst"] or s["count"] >= 10, 3)),
    ],
    "link_up": [
        ("Link kembali up setelah putus",
         "Pasangan dari event link_down — baca bersama event link_down "
         "di waktu yang sama.",
         "Cek event link_down yang berpasangan untuk akar masalah.",
         lambda s: _f(True, 2)),
    ],
    "auth_failure": [
        ("Kredensial salah / kedaluwarsa",
         "Login gagal karena password salah atau akun kedaluwarsa.",
         "Cek username di log mentah; reset kredensial bila perlu.",
         lambda s: _f(s["count"] < 10, 2)),
        ("Brute force / percobaan login massal",
         "Banyak percobaan login gagal dalam waktu singkat.",
         "Cek sumber IP percobaan; blokir bila dari luar; aktifkan "
         "rate-limit login.",
         lambda s: _f(s["burst"] or s["count"] >= 10, 3)),
        ("Perangkat monitoring dengan community salah",
         "NMS / script polling memakai community string yang salah.",
         "Cek konfigurasi SNMP di NMS.",
         lambda s: _f("snmp" in s["msg"], 3)),
    ],
    "port_security": [
        ("MAC-address-limit (1 MAC) terlampaui",
         "Port ini hanya mengizinkan 1 MAC address. MAC kedua yang "
         "muncul — perangkat kedua di balik port, VM, atau perangkat "
         "yang MAC-nya berubah — langsung memicu alarm dan paketnya "
         "ditolak (restrict).",
         "Cek MAC yang ditolak di log mentah; cek perangkat di balik "
         "port (switch kecil / VM / AP); daftarkan MAC sah bila perlu.",
         lambda s: _f(True, 3)),
        ("MAC bergerak antar port (MAC flapping)",
         "MAC yang sama muncul di port berbeda — perangkat dipindah, "
         "atau ada dua perangkat dengan MAC sama.",
         "Cek FDB di beberapa switch untuk MAC tersebut.",
         lambda s: _f(s["count"] >= 5, 2)),
    ],
    "environment": [
        ("Suhu tinggi / kipas / PSU",
         "Sensor suhu, kipas, atau power supply bermasalah.",
         "Cek suhu + status kipas/PSU lewat SNMP; cek ruangan.",
         lambda s: _f(True, 3)),
    ],
}

GENERIC_CAUSES = [
    ("Data kurang untuk menyimpulkan",
     "Pola event ini belum dipetakan ke penyebab spesifik. Baca pesan "
     "mentah dan korelasi port/owner untuk petunjuk.",
     "Cek Raw Syslog Feed di waktu kejadian; cek status port terkait.",
     lambda s: 2),
]


# ---------------------------------------------------------------------------
# Sinyal pola
# ---------------------------------------------------------------------------

def compute_signals(ev, bridge_known=True):
    now = time.time()
    first = ev["first_ts"] or now
    last = ev["last_ts"] or now
    span = max(last - first, 1)
    count = ev["count"] or 1
    msg = (ev.get("message") or "").lower()
    return {
        "count": count,
        "span_s": span,
        "span_h": span / 3600.0,
        "rate_min": count / (span / 60.0),
        "rate_hour": count / (span / 3600.0),
        "recency_s": max(now - last, 0),
        "fresh": (now - last) < 600,
        "single": count == 1,
        "burst": count >= 20 and span < 3600,
        "sustained": count >= 100 and span >= 3600,
        "msg": msg,
        "bridge_known": bridge_known,
    }


def pattern_line(s):
    if s["single"]:
        return "Kejadian tunggal — sekali saja, belum berulang."
    rate = s["rate_min"]
    if s["span_h"] < 1:
        base = "%d kejadian dalam %.0f menit (~%.1f/menit)" % (
            s["count"], s["span_s"] / 60.0, rate)
    else:
        base = "%d kejadian dalam %.1f jam (~%.1f/menit)" % (
            s["count"], s["span_h"], rate)
    if s["fresh"]:
        base += " — MASIH BERLANGSUNG (terakhir <10 menit lalu)."
    elif s["recency_s"] < 3600:
        base += " — terakhir %.0f menit lalu." % (s["recency_s"] / 60.0)
    else:
        base += " — terakhir %.1f jam lalu." % (s["recency_s"] / 3600.0)
    if s["burst"]:
        base += " Pola: BURST (padat dalam waktu singkat)."
    elif s["sustained"]:
        base += " Pola: BERULANG TERUS-MENERUS (bukan insiden sekali)."
    return base


FIT_LABEL = {3: "PALING MUNGKIN", 2: "MUNGKIN", 1: "KURANG MUNGKIN", 0: "TIDAK COCOK"}


def rank_causes(ev_type, signals):
    causes = CAUSES.get(ev_type, GENERIC_CAUSES)
    scored = []
    for title, why, check, fit_fn in causes:
        try:
            fit = fit_fn(signals)
        except Exception:  # noqa: BLE001
            fit = 1
        scored.append((fit, title, why, check))
    scored.sort(key=lambda x: -x[0])
    return [c for c in scored if c[0] > 0] or scored[:1]


# ---------------------------------------------------------------------------
# Pembacaan DB
# ---------------------------------------------------------------------------

def load_events(db_path):
    c = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True)
    c.row_factory = sqlite3.Row
    rows = c.execute(
        "SELECT id, type, source_ip, host, interface, mac, vendor, count,"
        " first_ts, last_ts, severity, confidence, dedupe_key, message,"
        " correlation FROM events ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def load_inventory(dash_path):
    inv = {"switches": {}, "bridge_macs": set()}
    if not dash_path:
        return inv
    try:
        c = sqlite3.connect("file:%s?mode=ro" % dash_path, uri=True)
        for r in c.execute(
                "SELECT ip, sys_name, name, vendor, model, community "
                "FROM switches"):
            inv["switches"][r[0]] = {
                "sys_name": r[1], "name": r[2], "vendor": r[3], "model": r[4],
                "community": r[5]}
    except Exception as e:  # noqa: BLE001
        print("Peringatan: tidak bisa baca DB dashboard: %s" % e, file=sys.stderr)
    return inv


def resolve_dashboard_db(explicit):
    """Cari DB dashboard: argumen eksplisit dulu, lalu path container."""
    if explicit:
        return explicit
    for p in ("/app/dashboard/data/mimbar.sqlite3",
              "/data/mimbar.sqlite3"):
        try:
            with open(p, "rb"):
                pass
            return p
        except OSError:  # noqa: BLE001
            continue
    return None


# ---------------------------------------------------------------------------
# Analisa broadcast per port (mode --broadcast, via SNMP live)
# ---------------------------------------------------------------------------
# Counter dipakai: IF-MIB ifHCInBroadcastPkts (.9) + ifHCOutBroadcastPkts
# (.13) per ifIndex, dua sampel berjeda --seconds. Ambang di bawah ini
# HEURISTIK, bukan standar: broadcast ARP normal di IXP bisa ratusan pps
# di trunk/uplink — bandingkan selalu dengan baseline switch itu sendiri.
BCAST_VERY_HIGH_PPS = 1000   # >= ini: SANGAT TINGGI, kemungkinan storm
BCAST_HIGH_PPS = 100         # >= ini: TINGGI, pantau
BCAST_DOMINANT_SHARE = 0.5   # satu port > 50% total broadcast switch


def _snmp_walk(ip, community, oid):
    """snmpwalk satu OID -> {ifIndex: nilai mentah (str)}. Kosong bila gagal."""
    if not shutil.which("snmpwalk"):
        raise RuntimeError(
            "snmpwalk tidak ada di container ini — jalankan mode "
            "--broadcast di dalam container arouterserver-dashboard "
            "(atau mimbar-telegram), bukan syslog-analyzer.")
    try:
        r = subprocess.run(
            ["snmpwalk", "-v2c", "-c", community, "-t", "3", "-r", "1",
             ip, oid],
            capture_output=True, text=True, timeout=90)
    except Exception as e:  # noqa: BLE001
        print("  SNMP %s %s: %s" % (ip, oid, e), file=sys.stderr)
        return {}
    out = {}
    for ln in (r.stdout + r.stderr).splitlines():
        # "iso.3.6.1.2.1.31.1.1.1.9.450 = Counter64: 3479851078"
        # atau "IF-MIB::ifName.450 = STRING: \"Trunk 2\""
        m = re.search(r"\.(\d+)\s*=\s*\w+:\s*(.+)$", ln.strip())
        if not m:
            continue
        out[m.group(1)] = m.group(2).strip().strip('"')
    return out


def _to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):  # noqa: BLE001
        return None


def _bcast_sample(ip, community):
    names = _snmp_walk(ip, community, "1.3.6.1.2.1.31.1.1.1.1")
    bcin = {k: _to_int(v) for k, v in
            _snmp_walk(ip, community,
                       "1.3.6.1.2.1.31.1.1.1.9").items()}
    bcout = {k: _to_int(v) for k, v in
             _snmp_walk(ip, community,
                        "1.3.6.1.2.1.31.1.1.1.13").items()}
    return {"names": names,
            "in": {k: v for k, v in bcin.items() if v is not None},
            "out": {k: v for k, v in bcout.items() if v is not None}}


def broadcast_analyze(inv, only_ips, seconds, as_json):
    targets = []
    for ip, sw in sorted(inv["switches"].items()):
        if only_ips and ip not in only_ips:
            continue
        if not sw.get("community"):
            print("Lewati %s: tidak ada community di DB." % ip,
                  file=sys.stderr)
            continue
        targets.append((ip, sw))
    if not targets:
        print("Tidak ada switch dengan community SNMP di DB dashboard.",
              file=sys.stderr)
        return 1
    results = []
    for ip, sw in targets:
        label = sw.get("sys_name") or sw.get("name") or ip
        try:
            s1 = _bcast_sample(ip, sw["community"])
        except RuntimeError as e:
            print(str(e), file=sys.stderr)
            return 1
        if not s1["in"]:
            print("%s (%s): counter broadcast tidak menjawab — lewati."
                  % (label, ip), file=sys.stderr)
            continue
        print("Mengambil sampel kedua %s (%s) dalam %d detik..."
              % (label, ip, seconds), file=sys.stderr)
        time.sleep(seconds)
        s2 = _bcast_sample(ip, sw["community"])
        rows = []
        total_in = total_out = 0.0
        for idx, v2 in s2["in"].items():
            v1 = s1["in"].get(idx)
            if v1 is None:
                continue
            d_in = v2 - v1
            o2 = s2["out"].get(idx, 0)
            o1 = s1["out"].get(idx, 0)
            d_out = o2 - o1
            if d_in < 0 or d_out < 0:
                continue  # counter reset / discontinuity
            pps_in = d_in / float(seconds)
            pps_out = d_out / float(seconds)
            total_in += pps_in
            total_out += pps_out
            rows.append({
                "ifIndex": idx,
                "name": s2["names"].get(idx, "ifIndex %s" % idx),
                "pps_in": pps_in, "pps_out": pps_out,
            })
        rows.sort(key=lambda r: -r["pps_in"])
        for r in rows:
            r["share_in"] = (r["pps_in"] / total_in) if total_in > 0 else 0.0
            if r["pps_in"] >= BCAST_VERY_HIGH_PPS or r["share_in"] >= 0.5:
                r["flag"] = "SANGAT TINGGI"
            elif r["pps_in"] >= BCAST_HIGH_PPS:
                r["flag"] = "TINGGI"
            else:
                r["flag"] = ""
        results.append({"ip": ip, "label": label, "seconds": seconds,
                        "total_in": total_in, "total_out": total_out,
                        "ports": rows})
    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return 0
    print("Analisa broadcast per port — %s"
          % datetime.now().strftime("%d %b %Y %H:%M WIB"))
    print("Metode: counter ifHCIn/OutBroadcastPkts (SNMP IF-MIB), "
          "2 sampel berjeda %d detik." % seconds)
    for res in results:
        print("=" * 72)
        print("%s (%s)" % (res["label"], res["ip"]))
        print("  Total broadcast: %.1f pps masuk · %.1f pps keluar · "
              "%d port" % (res["total_in"], res["total_out"],
                           len(res["ports"])))
        print("  %-26s %-7s %10s %10s %6s  %s" % (
            "Port", "ifIndex", "In pps", "Out pps", "Share", "Flag"))
        for r in res["ports"][:15]:
            print("  %-26s %-7s %10.1f %10.1f %5.0f%%  %s" % (
                r["name"][:26], r["ifIndex"], r["pps_in"], r["pps_out"],
                r["share_in"] * 100, r["flag"]))
        if len(res["ports"]) > 15:
            print("  ... dan %d port lain (lihat --json)."
                  % (len(res["ports"]) - 15))
    print("Keterangan: ambang heuristik — >=%d pps SANGAT TINGGI "
          "(kemungkinan broadcast storm), >=%d pps TINGGI (pantau), "
          "satu port >50%% total = dominasi. Broadcast ARP normal di IXP "
          "bisa ratusan pps di trunk — bandingkan dengan baseline."
          % (BCAST_VERY_HIGH_PPS, BCAST_HIGH_PPS))
    return 0


def fmt_ts(ts):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().strftime(
            "%d %b %Y %H:%M")
    except Exception:  # noqa: BLE001
        return "-"


# ---------------------------------------------------------------------------
# Laporan
# ---------------------------------------------------------------------------

def analyze_event(ev, inv):
    import re
    msg = ev.get("message") or ""
    m = re.search(r"Bridge\s+([0-9A-Fa-f-]{17})", msg)
    bridge_mac = m.group(1) if m else None
    # Bridge dikenal bila MAC-nya cocok dengan salah satu switch inventory
    # (inventory tidak menyimpan MAC bridge; anggap tidak dikenal kecuali
    # terbukti — aturan BPDU tak dikenal tetap tampil dengan skor sedang).
    signals = compute_signals(ev, bridge_known=False)
    causes = rank_causes(ev["type"], signals)
    return {"event": ev, "signals": signals, "causes": causes,
            "bridge_mac": bridge_mac}


def print_event_report(a, inv):
    ev = a["event"]
    s = a["signals"]
    sw = inv["switches"].get(ev["source_ip"], {})
    name = sw.get("sys_name") or sw.get("name") or ev.get("host") or ev["source_ip"]
    print("=" * 72)
    print("#%s %s — %s (%s)" % (ev["id"], ev["type"], name, ev["source_ip"]))
    print("  Severity %s · confidence %s · count %s · %s s/d %s" % (
        ev.get("severity"), ev.get("confidence"), ev["count"],
        fmt_ts(ev["first_ts"]), fmt_ts(ev["last_ts"])))
    if ev.get("interface") or ev.get("mac"):
        print("  Interface: %s · MAC: %s · Vendor: %s" % (
            ev.get("interface") or "-", ev.get("mac") or "-",
            ev.get("vendor") or "Unknown"))
    if a["bridge_mac"]:
        print("  Bridge di pesan: %s" % a["bridge_mac"])
    print("  Pola: %s" % pattern_line(s))
    print("  Kemungkinan penyebab (aturan tetap, tanpa AI):")
    for i, (fit, title, why, check) in enumerate(a["causes"], 1):
        print("    %d. [%s] %s" % (i, FIT_LABEL[fit], title))
        print("       %s" % why)
        print("       Cek: %s" % check)
    print()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", default="/data/syslog.sqlite3",
                    help="path DB analyzer (default /data/syslog.sqlite3)")
    ap.add_argument("--dashboard-db", default=None,
                    help="path DB dashboard mimbar.sqlite3 (opsional)")
    ap.add_argument("--event", type=int, default=None,
                    help="analisa satu event berdasarkan id")
    ap.add_argument("--json", action="store_true",
                    help="keluaran JSON, bukan teks")
    ap.add_argument("--broadcast", action="store_true",
                    help="analisa broadcast per port via SNMP live "
                    "(jalan di container arouterserver-dashboard)")
    ap.add_argument("--switch", action="append", default=None,
                    help="IP switch untuk --broadcast (bisa diulang; "
                    "default: semua switch di inventory)")
    ap.add_argument("--seconds", type=int, default=60,
                    help="jeda antar sampel counter untuk --broadcast "
                    "(default 60 detik)")
    args = ap.parse_args()

    if args.broadcast:
        dash_db = resolve_dashboard_db(args.dashboard_db)
        if not dash_db:
            print("DB dashboard tidak ditemukan — beri --dashboard-db "
                  "atau jalankan di container arouterserver-dashboard.",
                  file=sys.stderr)
            return 1
        inv = load_inventory(dash_db)
        return broadcast_analyze(inv, set(args.switch or []),
                                 args.seconds, args.json)

    try:
        events = load_events(args.db)
    except Exception as e:  # noqa: BLE001
        print("Gagal baca DB %s: %s" % (args.db, e), file=sys.stderr)
        return 1
    inv = load_inventory(args.dashboard_db)
    if args.event is not None:
        events = [e for e in events if e["id"] == args.event]
        if not events:
            print("Event id %s tidak ditemukan." % args.event, file=sys.stderr)
            return 1

    analyzed = [analyze_event(e, inv) for e in events]
    if args.json:
        out = []
        for a in analyzed:
            ev = a["event"]
            out.append({
                "id": ev["id"], "type": ev["type"],
                "source_ip": ev["source_ip"], "count": ev["count"],
                "first_ts": ev["first_ts"], "last_ts": ev["last_ts"],
                "rate_per_min": round(a["signals"]["rate_min"], 2),
                "pattern": pattern_line(a["signals"]),
                "bridge_mac": a["bridge_mac"],
                "causes": [{"fit": f, "label": FIT_LABEL[f], "title": t,
                            "why": w, "check": c}
                           for f, t, w, c in a["causes"]],
            })
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    total_logs = None
    try:
        c = sqlite3.connect("file:%s?mode=ro" % args.db, uri=True)
        total_logs = c.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    except Exception:  # noqa: BLE001
        pass
    print("Analisa syslog IXP — %s" % datetime.now().strftime("%d %b %Y %H:%M WIB"))
    print("DB: %s · %d event · %s log" % (
        args.db, len(events), total_logs if total_logs is not None else "?"))
    print("Metode: aturan tetap (frekuensi + rentang + kata kunci + korelasi).")
    print()
    for a in analyzed:
        print_event_report(a, inv)
    print("Catatan: ini daftar kemungkinan berdasarkan pola yang teramati, "
          "bukan diagnosis pasti. Pastikan dengan perintah Cek di tiap item.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
