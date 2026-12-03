#!/usr/bin/env python3
import os,sqlite3,time,smtplib,ssl
from email.message import EmailMessage
DB=os.getenv("MIMBAR_DB","/opt/arouterserver/dashboard/data/mimbar.sqlite3"); H=os.getenv("MIMBAR_SMTP_HOST","").strip(); P=int(os.getenv("MIMBAR_SMTP_PORT","587")); U=os.getenv("MIMBAR_SMTP_USER",""); W=os.getenv("MIMBAR_SMTP_PASS",""); F=os.getenv("MIMBAR_EMAIL_SENDER","").strip()
if not(H and F): print("SMTP disabled: missing MIMBAR_SMTP_HOST or MIMBAR_EMAIL_SENDER",flush=True); raise SystemExit(0)
while True:
 with sqlite3.connect(DB,timeout=30) as c:
  c.row_factory=sqlite3.Row; r=c.execute("SELECT * FROM email_outbox WHERE sent IS NULL AND next_try<=? ORDER BY id LIMIT 1",(time.time(),)).fetchone()
  if not r: time.sleep(3); continue
  try:
   m=EmailMessage(); m["From"]=F; m["To"]=r["recipient"]; m["Subject"]=r["subject"]; m.set_content(r["body"])
   with smtplib.SMTP(H,P,timeout=20) as s:
    s.ehlo()
    if os.getenv("MIMBAR_SMTP_STARTTLS","1")=="1": s.starttls(context=ssl.create_default_context()); s.ehlo()
    if U: s.login(U,W)
    s.send_message(m)
   c.execute("UPDATE email_outbox SET sent=?,error=NULL WHERE id=? AND sent IS NULL",(time.time(),r["id"])); print("sent id=%s"%r["id"],flush=True)
  except Exception as e:
   a=r["attempts"]+1; c.execute("UPDATE email_outbox SET attempts=?,next_try=?,error=? WHERE id=? AND sent IS NULL",(a,time.time()+min(3600,30*2**min(a-1,7)),type(e).__name__,r["id"])); print("retry id=%s error=%s attempts=%s"%(r["id"],type(e).__name__,a),flush=True)
