import json, sqlite3, threading, time, uuid, logging, webbrowser
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone
import psutil, socket, ipaddress, csv, os, shutil
from backup_manager import BackupManager, inspect_database
import intelligence
ROOT=Path(__file__).resolve().parent
DB=(ROOT/'data'/'v1_final_test.db') if ROOT.parent.name=='development' else ROOT.parent/'data'/'monitor_history.db'
def stamp():return datetime.now(timezone.utc).isoformat(timespec='seconds')
def open_city_reader(path=None):
    path=Path(path) if path else ROOT/'GeoLite2-City.mmdb'
    if not path.is_file():return None
    try:
        import geoip2.database
    except ImportError:
        raise RuntimeError('GeoLite2-City.mmdb exists but geoip2 is not installed. Run: python -m pip install geoip2')
    return geoip2.database.Reader(str(path))

def city_location(endpoint,reader):
    try:
        ip=ipaddress.ip_address(endpoint.rsplit(':',1)[0].strip('[]'))
        if not ip.is_global:return None
        result=reader.city(str(ip))
        lat=result.location.latitude;lon=result.location.longitude
        if lat is None or lon is None:return None
        return {'country':result.country.name or 'Unknown','lat':lat,'lon':lon,
                'accuracy_km':result.location.accuracy_radius,'city':result.city.name}
    except (ValueError,LookupError):return None
    except Exception as exc:
        if exc.__class__.__name__=='AddressNotFoundError':return None
        raise

def load_geoip(path=None):
    """Optional offline CSV: network,country,latitude,longitude. No web lookups."""
    path=Path(path) if path else ROOT/'geoip.csv'
    entries=[]
    if not path.is_file():return entries
    with path.open(newline='',encoding='utf-8-sig') as f:
        for row in csv.DictReader(f):
            try:
                net=ipaddress.ip_network(row['network'].strip(),strict=False)
                lat=float(row['latitude']);lon=float(row['longitude'])
                if not (-90<=lat<=90 and -180<=lon<=180):continue
                entries.append((net,row['country'].strip(),lat,lon))
            except (KeyError,ValueError):continue
    entries.sort(key=lambda e:e[0].prefixlen,reverse=True)
    return entries

def locate(endpoint,entries):
    try:
        host=endpoint.rsplit(':',1)[0].strip('[]')
        ip=ipaddress.ip_address(host)
        if not ip.is_global:return None
        for net,country,lat,lon in entries:
            if ip.version==net.version and ip in net:
                return {'country':country,'lat':lat,'lon':lon}
    except ValueError:pass
    return None

class Monitor:
    def __init__(self,path=DB,collector=None):
        path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
        self.lock=threading.RLock();self.stop=threading.Event();self.running=True;self.error=None;self.connections=[];self.last_scan_at=None
        self.collector=collector or collect
        self.geoip=load_geoip()
        self.city_reader=open_city_reader()
        self.geo_cache={}
        if path.exists():
            inspect_database(path)
            # Verified pre-migration snapshot, before any schema change.
            from backup_manager import BackupManager
            pre=BackupManager(path,backup_dir=path.parent/'pre_migration_backups')
            if not list((path.parent/'pre_migration_backups').glob('monitor_history_manual_*.db')):
                pre.create('manual')
        self.db=sqlite3.connect(path,timeout=10,check_same_thread=False)
        self.db.execute('PRAGMA busy_timeout=10000')
        with self.lock, self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,at TEXT NOT NULL,connections INTEGER NOT NULL)')
            self.db.execute('CREATE TABLE IF NOT EXISTS observations(scan_id TEXT NOT NULL,connection_key TEXT NOT NULL,application TEXT NOT NULL,protocol TEXT NOT NULL,local_address TEXT NOT NULL,remote_address TEXT NOT NULL,status TEXT NOT NULL,PRIMARY KEY(scan_id,connection_key))')
            self.db.execute('CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,started_at TEXT NOT NULL,ended_at TEXT,scans INTEGER NOT NULL DEFAULT 0,status TEXT NOT NULL)')
            intelligence.migrate(self.db)
            # Previous RUNNING/PAUSED sessions did not close normally.
            self.db.execute("UPDATE sessions SET status='INTERRUPTED', ended_at=COALESCE(ended_at,(SELECT last_success FROM monitoring_coverage WHERE session_id=sessions.id),started_at) WHERE status IN ('RUNNING','PAUSED') AND ended_at IS NULL")
            self.session=str(uuid.uuid4());self.db.execute('INSERT INTO sessions(id,started_at,status) VALUES (?,?,?)',(self.session,stamp(),'RUNNING'))
        self._last_success_mono=None
        self.worker=threading.Thread(target=self.loop,name='scan-worker',daemon=True);self.worker.start()
    def loop(self):
        while not self.stop.is_set():
            try:
                with self.lock: active=self.running
                if active:
                    rows=self.collector();sid=str(uuid.uuid4())
                    with self.lock:
                        if self.running and not self.stop.is_set():
                            with self.db:
                                self.db.execute('INSERT INTO scans VALUES (?,?,?)',(sid,stamp(),len(rows)))
                                self.db.executemany('INSERT INTO observations VALUES (?,?,?,?,?,?,?)',[(sid,r['key'],r['application'],r['protocol'],r['local'],r['remote'],r['status']) for r in {r['key']:r for r in rows}.values()])
                                intelligence.record(self.db,sid,stamp(),rows)
                                now=time.monotonic()
                                elapsed=min(5.0,max(0,now-self._last_success_mono)) if self._last_success_mono is not None else 0
                                self.db.execute('INSERT INTO monitoring_coverage(session_id,active_seconds,last_success) VALUES(?,?,?) ON CONFLICT(session_id) DO UPDATE SET active_seconds=active_seconds+excluded.active_seconds,last_success=excluded.last_success',(self.session,elapsed,stamp()))
                                self._last_success_mono=now
                                self.db.execute('UPDATE sessions SET scans=scans+1 WHERE id=?',(self.session,))
                            self.connections=rows;self.last_scan_at=stamp();self.error=None
            except Exception as exc:
                logging.exception('Scan failed')
                with self.lock:self.error=str(exc)
            self.stop.wait(5)
    def state(self):
        with self.lock:
            return {'running':self.running,'error':self.error,'connections':self.connections[:500], 'last_scan_at':self.last_scan_at, 'applications':len({r['application'] for r in self.connections}), 'destinations':len({r['remote'] for r in self.connections if r['remote']!='N/A'}), 'scans':self.db.execute('SELECT scans FROM sessions WHERE id=?',(self.session,)).fetchone()[0], 'locations':self.locations(), 'geoip_enabled':bool(self.city_reader or self.geoip), 'geoip_source':'GeoLite2 City (offline)' if self.city_reader else ('Offline CSV' if self.geoip else 'Not configured')}
    def locations(self):
        grouped={}
        for r in self.connections:
            endpoint=r['remote']
            if endpoint not in self.geo_cache:
                self.geo_cache[endpoint]=(city_location(endpoint,self.city_reader) if self.city_reader else None) or locate(endpoint,self.geoip)
            loc=self.geo_cache[endpoint]
            if loc:
                key=(r['remote'],loc['lat'],loc['lon'])
                if key not in grouped:grouped[key]={**loc,'remote':r['remote'],'applications':set(),'count':0}
                grouped[key]['applications'].add(r['application']);grouped[key]['count']+=1
        return [{**v,'applications':sorted(v['applications'])} for v in grouped.values()]
    def dashboard(self):
        with self.lock:
            q=lambda sql:self.db.execute(sql).fetchall()
            return {
                **intelligence.dashboard(self.db),



                'scans':q('SELECT at,connections FROM scans ORDER BY at DESC LIMIT 100'),
                'interfaces':[(name, ", ".join(str(a.address) for a in addrs)) for name,addrs in psutil.net_if_addrs().items()],
                'status':self.running
            }
    def toggle(self):
        with self.lock,self.db:
            self.running=not self.running
            self._last_success_mono=None
            self.db.execute('UPDATE sessions SET status=? WHERE id=?',('RUNNING' if self.running else 'PAUSED',self.session))
            return {'running':self.running}
    def close(self):
        self.stop.set();self.worker.join(timeout=15)
        if self.worker.is_alive():raise RuntimeError('Worker did not stop; database remains open')
        with self.lock,self.db:self.db.execute('UPDATE sessions SET status=?,ended_at=? WHERE id=?',('COMPLETED',stamp(),self.session))
        self.db.close()
        if self.city_reader:self.city_reader.close()
def collect():
    out=[]
    for c in psutil.net_connections(kind='inet'):
        try:name=psutil.Process(c.pid).name() if c.pid else 'Unknown'
        except (psutil.NoSuchProcess,psutil.AccessDenied,psutil.ZombieProcess):name='Unknown'
        local=f'{c.laddr.ip}:{c.laddr.port}' if c.laddr else 'N/A'
        remote=f'{c.raddr.ip}:{c.raddr.port}' if c.raddr else 'N/A'
        proto='TCP' if c.type==socket.SOCK_STREAM else 'UDP'
        out.append({'key':f'{c.pid}|{proto}|{local}|{remote}','application':name,'protocol':proto,'local':local,'remote':remote,'status':c.status or 'UNKNOWN'})
    return out
class Handler(BaseHTTPRequestHandler):
    def send(self,body,kind='application/json'):
        data=body if isinstance(body,bytes) else json.dumps(body).encode()
        self.send_response(200);self.send_header('Content-Type',kind);self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    def do_GET(self):
        if self.path=='/':self.send((ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
        elif self.path=='/api/state':self.send(self.server.monitor.state())
        elif self.path=='/api/dashboard':self.send(self.server.monitor.dashboard())
        elif self.path=='/api/protection/status':self.send(self.server.protection.status())
        elif self.path=='/land.json':self.send((ROOT/'land.json').read_bytes())
        else:self.send_error(404)
    def do_POST(self):
        if self.path=='/api/toggle':self.send(self.server.monitor.toggle())
        elif self.path=='/api/destinations/acknowledge':
            try:
                size=int(self.headers.get('Content-Length','0'))
                if not 0<size<=4096:raise ValueError('Invalid request length')
                obj=json.loads(self.rfile.read(size))
                app=obj['application'];remote=obj['remote']
                if not isinstance(app,str) or not isinstance(remote,str):raise ValueError('Invalid fields')
                with self.server.monitor.lock,self.server.monitor.db:
                    updated=intelligence.acknowledge(self.server.monitor.db,app,remote)
                self.send({'ok':updated})
            except (ValueError,KeyError,TypeError,json.JSONDecodeError) as exc:self.send({'ok':False,'error':str(exc)})
        elif self.path.startswith('/api/protection/'):
            try:
                manager=self.server.protection
                actions={'/api/protection/backup':lambda:manager.create('manual'),'/api/protection/verify':manager.verify,'/api/protection/recovery-test':manager.recovery_test}
                if self.path not in actions:return self.send_error(404)
                self.send({'ok':True,'result':actions[self.path]()})
            except Exception as exc:
                self.send({'ok':False,'error':str(exc)})
        else:self.send_error(404)
    def log_message(self,*args):pass
def main():
    logging.basicConfig(level=logging.INFO)
    monitor=Monitor()
    protection=BackupManager(DB, external_dir=os.environ.get('NSM_EXTERNAL_BACKUP_DIR'))
    backup_stop=threading.Event()
    def backup_loop():
        while not backup_stop.is_set():
            try:
                protection.create('auto')
            except Exception:
                logging.exception('Automatic backup failed')
            backup_stop.wait(60)
    backup_worker=threading.Thread(target=backup_loop,name='backup-worker',daemon=True)
    backup_worker.start()
    try:
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler);server.monitor=monitor;server.protection=protection
        url=f'http://127.0.0.1:{server.server_port}/';print('Local dashboard:',url,flush=True)
        print('Ctrl+C to stop',flush=True);webbrowser.open(url)
        try:server.serve_forever()
        except KeyboardInterrupt:pass
        finally:server.server_close()
    finally:
        backup_stop.set();backup_worker.join(timeout=30);monitor.close()
if __name__=='__main__':main()
