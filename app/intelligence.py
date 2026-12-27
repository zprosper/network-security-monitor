"""Transactional, observation-based network intelligence. No packet capture or threat scoring."""
import hashlib
from datetime import datetime, timezone

def identity(row):
    # Stable across PID changes, but preserves local port to distinguish socket observations.
    return hashlib.sha256('\x1f'.join(str(row.get(k,'')) for k in ('application','protocol','local','remote')).encode()).hexdigest()

def migrate(db):
    db.executescript('''
    CREATE TABLE IF NOT EXISTS connection_history(
      identity TEXT PRIMARY KEY, application TEXT NOT NULL, protocol TEXT NOT NULL,
      local_address TEXT NOT NULL, remote_address TEXT NOT NULL, status TEXT NOT NULL,
      first_seen TEXT NOT NULL,last_seen TEXT NOT NULL,observations INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS destination_history(
      application TEXT NOT NULL,remote_address TEXT NOT NULL,first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,observations INTEGER NOT NULL DEFAULT 0,
      acknowledged INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(application,remote_address));
    CREATE TABLE IF NOT EXISTS application_scans(
      scan_id TEXT NOT NULL,application TEXT NOT NULL,PRIMARY KEY(scan_id,application));
    CREATE TABLE IF NOT EXISTS destination_scans(
      scan_id TEXT NOT NULL,application TEXT NOT NULL,remote_address TEXT NOT NULL,
      PRIMARY KEY(scan_id,application,remote_address));
    CREATE TABLE IF NOT EXISTS monitoring_coverage(
      session_id TEXT PRIMARY KEY,active_seconds REAL NOT NULL DEFAULT 0,
      last_success TEXT,FOREIGN KEY(session_id) REFERENCES sessions(id));
    CREATE INDEX IF NOT EXISTS ix_history_last ON connection_history(last_seen);
    CREATE INDEX IF NOT EXISTS ix_dest_last ON destination_history(last_seen);
    ''')

def record(db, scan_id, at, rows):
    unique={identity(r):r for r in rows}
    for key,r in unique.items():
        values=(key,r['application'],r['protocol'],r['local'],r['remote'],r['status'],at,at)
        db.execute('''INSERT INTO connection_history(identity,application,protocol,local_address,remote_address,status,first_seen,last_seen,observations)
          VALUES(?,?,?,?,?,?,?,?,1) ON CONFLICT(identity) DO UPDATE SET last_seen=excluded.last_seen,
          status=excluded.status,observations=connection_history.observations+1''',values)
    apps={r['application'] for r in unique.values()}
    destinations={(r['application'],r['remote']) for r in unique.values() if r['remote']!='N/A'}
    db.executemany('INSERT OR IGNORE INTO application_scans VALUES (?,?)',[(scan_id,a) for a in apps])
    db.executemany('INSERT OR IGNORE INTO destination_scans VALUES (?,?,?)',[(scan_id,a,d) for a,d in destinations])
    for app,remote in destinations:
        db.execute('''INSERT INTO destination_history(application,remote_address,first_seen,last_seen,observations,acknowledged)
          VALUES(?,?,?,?,1,0) ON CONFLICT(application,remote_address) DO UPDATE SET
          last_seen=excluded.last_seen,observations=destination_history.observations+1''',(app,remote,at,at))

def acknowledge(db,application,remote):
    cur=db.execute('UPDATE destination_history SET acknowledged=1 WHERE application=? AND remote_address=?',(application,remote))
    return cur.rowcount>0

def dashboard(db):
    q=lambda sql:db.execute(sql).fetchall()
    return {
      'history':q('SELECT application,protocol,local_address,remote_address,status,first_seen,last_seen,observations FROM connection_history ORDER BY last_seen DESC LIMIT 500'),
      'apps':q('SELECT application,COUNT(*),SUM(observations),COUNT(DISTINCT remote_address),MIN(first_seen),MAX(last_seen) FROM destination_history GROUP BY application ORDER BY SUM(observations) DESC LIMIT 500'),
      'destinations':q('SELECT application,remote_address,first_seen,last_seen,observations,acknowledged FROM destination_history ORDER BY first_seen DESC LIMIT 500'),
      'destination_intelligence':q('SELECT remote_address,COUNT(DISTINCT application),SUM(observations),MIN(first_seen),MAX(last_seen) FROM destination_history GROUP BY remote_address ORDER BY SUM(observations) DESC LIMIT 500'),
      'behavior':q('''SELECT d.application,d.remote_address,d.observations,
         (SELECT COUNT(*) FROM application_scans a WHERE a.application=d.application) AS app_scans,
         (SELECT COUNT(*) FROM destination_scans x WHERE x.application=d.application AND x.remote_address=d.remote_address) AS destination_scans
         FROM destination_history d ORDER BY d.observations DESC LIMIT 500'''),
      'baselines':q('SELECT substr(at,1,10),COUNT(*),ROUND(AVG(connections),2),MIN(connections),MAX(connections) FROM scans GROUP BY substr(at,1,10) ORDER BY substr(at,1,10) DESC LIMIT 100'),
      'sessions':q('''SELECT s.started_at,COALESCE(s.ended_at,''),s.scans,s.status,
         ROUND(COALESCE(c.active_seconds,0),1),COALESCE(c.last_success,'')
         FROM sessions s LEFT JOIN monitoring_coverage c ON c.session_id=s.id ORDER BY s.started_at DESC LIMIT 100''')
    }
