import sqlite3, time, os, json

DDL="""CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY,ts REAL NOT NULL,received REAL NOT NULL,source_ip TEXT,host TEXT,pri INTEGER,severity INTEGER,interface TEXT,mac TEXT,vendor TEXT,message TEXT,raw TEXT);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_logs_src ON logs(source_ip,ts);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,first_ts REAL,last_ts REAL,count INTEGER,type TEXT,severity INTEGER,confidence REAL,dedupe_key TEXT UNIQUE,log_id INTEGER,source_ip TEXT,host TEXT,interface TEXT,mac TEXT,vendor TEXT,message TEXT,correlation TEXT);
CREATE INDEX IF NOT EXISTS idx_events_last ON events(last_ts);
CREATE TABLE IF NOT EXISTS snmp_ports(switch_ip TEXT,if_index INTEGER,if_name TEXT,if_alias TEXT,if_descr TEXT,updated REAL,PRIMARY KEY(switch_ip,if_index));"""


class Store:
    BUSY_TIMEOUT = 5000   # ms
    RETRY = 5             # jumlah percobaan ulang

    def __init__(self, path, retention=129600):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self.retention = retention
        # inisialisasi: WAL + DDL, koneksi eksplisit
        c = self._open()
        try:
            c.execute('PRAGMA journal_mode=WAL')
            c.execute('PRAGMA synchronous=NORMAL')
            c.executescript(DDL)
            c.commit()
        finally:
            c.close()
        self._last_prune = 0

    def _open(self):
        c = sqlite3.connect(self.path, timeout=self.BUSY_TIMEOUT / 1000.0,
                            isolation_level=None)
        c.row_factory = sqlite3.Row
        try:
            c.execute('PRAGMA busy_timeout=%d' % self.BUSY_TIMEOUT)
            c.execute('PRAGMA foreign_keys=OFF')
        except sqlite3.Error:
            pass
        return c

    def _retry(self, fn):
        """Jalankan fn dengan retry saat database terkunci."""
        last = None
        for i in range(self.RETRY):
            try:
                return fn()
            except sqlite3.OperationalError as e:
                msg = str(e).lower()
                if 'locked' not in msg and 'busy' not in msg:
                    raise
                last = e
                time.sleep(0.05 * (2 ** i))
        raise last

    def conn(self):
        return self._open()

    def add(self, p, events, correlate):
        def _do():
            c = self._open()
            try:
                c.execute('BEGIN IMMEDIATE')
                cur = c.execute(
                    'insert into logs(ts,received,source_ip,host,pri,severity,'
                    'interface,mac,vendor,message,raw) values(?,?,?,?,?,?,?,?,?,?,?)',
                    (p['ts'], time.time(), p.get('source_ip'), p.get('host'),
                     p.get('pri'), p.get('severity'), p.get('interface'),
                     p.get('mac'), p.get('vendor'), p.get('message'), p.get('raw')))
                lid = cur.lastrowid
                for e in events:
                    corr = correlate(p)
                    row = c.execute('select id,count from events where dedupe_key=?',
                                    (e['dedupe_key'],)).fetchone()
                    if row:
                        c.execute('update events set last_ts=?,count=count+1,'
                                  'log_id=?,message=?,correlation=? where id=?',
                                  (p['ts'], lid, p.get('message'),
                                   json.dumps(corr), row['id']))
                    else:
                        c.execute(
                            'insert into events(first_ts,last_ts,count,type,severity,'
                            'confidence,dedupe_key,log_id,source_ip,host,interface,'
                            'mac,vendor,message,correlation) '
                            'values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (p['ts'], p['ts'], 1, e['type'], e['severity'],
                             e['confidence'], e['dedupe_key'], lid,
                             p.get('source_ip'), p.get('host'), p.get('interface'),
                             p.get('mac'), p.get('vendor'), p.get('message'),
                             json.dumps(corr)))
                c.execute('COMMIT')
                return lid
            except Exception:
                try:
                    c.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
                raise
            finally:
                c.close()

        lid = self._retry(_do)
        # prune maksimal sekali per menit, tidak di jalur kritis
        now = time.time()
        if now - getattr(self, '_last_prune', 0) > 60:
            self._last_prune = now
            try:
                self.prune()
            except Exception:
                pass
        return lid

    def prune(self):
        cutoff = time.time() - self.retention

        def _do():
            c = self._open()
            try:
                c.execute('BEGIN IMMEDIATE')
                c.execute('delete from logs where ts<?', (cutoff,))
                c.execute('delete from events where last_ts<?', (cutoff,))
                c.execute('COMMIT')
            except Exception:
                try:
                    c.execute('ROLLBACK')
                except sqlite3.Error:
                    pass
                raise
            finally:
                c.close()

        try:
            self._retry(_do)
        except sqlite3.OperationalError:
            return
        # checkpoint terpisah, jangan gagalkan insert bila lock
        try:
            c = self._open()
            c.execute('pragma wal_checkpoint(PASSIVE)')
            c.close()
        except sqlite3.OperationalError:
            pass

    def list_logs(self, limit=20, offset=0, source=None):
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        where = ' where source_ip=? or host=?' if source else ''
        base = [source, source] if source else []
        c = self._open()
        try:
            items = [dict(r) for r in c.execute(
                'select * from logs' + where + ' order by ts desc, id desc limit ? offset ?',
                base + [limit, offset])]
            total = c.execute('select count(*) n from logs' + where,
                              base).fetchone()['n']
        finally:
            c.close()
        return {'items': items, 'total': total, 'limit': limit, 'offset': offset}

    def list_sources(self):
        c = self._open()
        try:
            return [dict(r) for r in c.execute(
                "select source_ip, max(nullif(host,'')) host, count(*) count, "
                "max(vendor) vendor, max(ts) last from logs "
                "where source_ip is not null or host is not null "
                "group by source_ip "
                "order by coalesce(max(nullif(host,'')),source_ip) collate nocase")]
        finally:
            c.close()

    def list_events(self, limit=100):
        c = self._open()
        try:
            return [dict(r) for r in c.execute(
                'select * from events order by last_ts desc limit ?',
                (min(int(limit), 500),))]
        finally:
            c.close()

    def summary(self):
        c = self._open()
        try:
            return {
                'logs': c.execute('select count(*) n from logs').fetchone()['n'],
                'events': c.execute('select count(*) n from events').fetchone()['n'],
                'by_type': [dict(r) for r in c.execute(
                    'select type,count(*) events,sum(count) count from events '
                    'group by type order by count desc')],
            }
        finally:
            c.close()
