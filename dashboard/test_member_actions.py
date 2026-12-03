import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
import server as app
import onboarding as ob

class MemberActions(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.old=app.DATA,app.DB
        app.DATA=Path(self.tmp.name);app.DB=app.DATA/'test.db'
        with app.connect() as c:
            c.executescript("CREATE TABLE events(id INTEGER PRIMARY KEY,at REAL,kind TEXT,detail TEXT,actor TEXT); CREATE TABLE locations(code TEXT PRIMARY KEY,name TEXT,clients TEXT,revision INTEGER); INSERT INTO locations VALUES('AG','Tulungagung','unchanged',3);")
        ob.init_db(app.connect)
    def tearDown(self):
        app.DATA,app.DB=self.old;self.tmp.cleanup()
    def request(self,origin='web',status='pending'):
        d=dict(location='AG',organization='Test',asn=13335,prefix4=['1.1.1.0/24'],prefix6=[],as_sets=[],contact='NOC',email='noc@example.invalid')
        with app.connect() as c:c.execute('INSERT INTO member_requests(id,chat_id,data,status,origin,created) VALUES(?,?,?,?,?,0)',('abcdef1234',123 if origin=='telegram' else None,json.dumps(d),status,origin))
        return 'abcdef1234'
    def test_web_rejection_durable_idempotent(self):
        rid=self.request();payload={'decision':'reject','reason':'Lengkapi bukti kepemilikan prefix.'}
        app.review_member(rid,payload,'admin')
        tables=app.query("SELECT name FROM sqlite_master WHERE type='table'")
        self.assertIn('email_outbox',[r['name'] for r in tables])
        rows=app.query('SELECT * FROM email_outbox');self.assertEqual(len(rows),1)
        self.assertIn(payload['reason'],rows[0]['body']);self.assertIn('ditolak',rows[0]['body'])
        self.assertEqual(rows[0]['recipient'],'noc@example.invalid')
        self.assertTrue(app.review_member(rid,payload,'admin')['idempotent'])
        self.assertEqual(len(app.query('SELECT * FROM email_outbox')),1)
        self.assertEqual(app.query('SELECT clients FROM locations',one=True)['clients'],'unchanged')

    def test_soft_delete_all_statuses_preserves_artifact(self):
        rid=self.request(status='approved');artifact=app.DATA/'member-drafts'/'fixture.yml'
        artifact.parent.mkdir();artifact.write_text('preserve')
        self.assertTrue(hasattr(app,'delete_member'),'member deletion absent')
        self.assertEqual(app.delete_member(rid,'admin')['status'],'deleted')
        self.assertEqual(app.query('SELECT status FROM member_requests',one=True)['status'],'approved')
        self.assertEqual(ob.listing(app.connect)['requests'],[])
        self.assertTrue(app.delete_member(rid,'admin')['idempotent'])
        self.assertEqual(artifact.read_text(),'preserve')
        with self.assertRaises(app.Problem):app.generate_member_draft(rid,'admin')
        self.assertEqual(app.query('SELECT revision FROM locations',one=True)['revision'],3)
    def test_telegram_sequence_no_peering(self):
        self.assertNotIn('peering4',ob.FIELDS)
        bot=ob.Conversation(app.connect)
        for uid,text in enumerate(['/start','AG','Jaringan Pengujian','AS13335','1.1.1.0/24','-','AS-CLOUDFLARE','Tim NOC','noc@example.invalid','KIRIM'],1):
            bot.handle({'update_id':uid,'message':{'chat':{'type':'private','id':123},'from':{'id':123},'text':text}})
        row=app.query('SELECT * FROM member_requests',one=True);self.assertEqual(row['status'],'pending')
        self.assertNotIn('peering4',json.loads(row['data']))
    def test_telegram_rejection_note_once_and_validation(self):
        rid=self.request('telegram')
        for note in ['', 'x'*1001, 'bad\r\nheader','bad\x00note','bad\x7fnote',None]:
            with self.assertRaises(app.Problem):app.review_member(rid,{'decision':'reject','reason':note},'admin')
        note='Bukti <ASN> & prefix belum sesuai.\nSilakan lengkapi.'
        app.review_member(rid,{'decision':'reject','reason':note},'admin')
        app.review_member(rid,{'decision':'reject','reason':note},'admin')
        rows=app.query('SELECT * FROM telegram_outbox');self.assertEqual(len(rows),1)
        self.assertIn('ditolak',rows[0]['text']);self.assertIn(note,rows[0]['text'])
        self.assertFalse(app.query('SELECT * FROM email_outbox'))

if __name__=='__main__':unittest.main()
