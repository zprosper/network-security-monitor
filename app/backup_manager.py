"""Verified SQLite backup, retention and non-destructive recovery checks.

Only uses the SQLite online backup API. Never restores over a live database.
"""
from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

REQUIRED_TABLES = {'scans', 'observations', 'sessions'}


def utcnow():
    return datetime.now(timezone.utc)


def inspect_database(path, required=REQUIRED_TABLES):
    """Read-only validation; never creates or repairs the source database."""
    path = Path(path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f'Database does not exist: {path}')
    uri = path.as_uri() + '?mode=ro'
    conn = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        conn.execute('PRAGMA busy_timeout=10000')
        integrity = conn.execute('PRAGMA integrity_check').fetchone()
        if integrity != ('ok',):
            raise sqlite3.DatabaseError(f'Database integrity check failed: {integrity}')
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = set(required) - tables
        if missing:
            raise sqlite3.DatabaseError('Required tables missing: ' + ', '.join(sorted(missing)))
        counts = {name: conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0] for name in sorted(required)}
        return {'healthy': True, 'integrity': 'ok', 'tables': sorted(tables), 'counts': counts}
    finally:
        conn.close()


class BackupManager:
    def __init__(self, database, backup_dir=None, external_dir=None, keep=7, hours=24):
        self.database = Path(database).resolve()
        self.backup_dir = Path(backup_dir or self.database.parent / 'backups').resolve()
        self.external_dir = Path(external_dir).resolve() if external_dir else None
        self.keep = int(keep)
        self.hours = float(hours)
        if self.keep < 1 or self.hours <= 0:
            raise ValueError('Backup retention and interval must be positive')
        self._lock = threading.Lock()
        self.last_error = None
        self.last_success = None

    def _files(self, directory=None, kind=None):
        directory = directory or self.backup_dir
        if not directory.exists():
            return []
        files = [p for p in directory.glob('monitor_history_*.db') if p.is_file()]
        if kind:
            files = [p for p in files if p.name.startswith('monitor_history_' + kind + '_')]
        return sorted(files, key=lambda p: (p.stat().st_mtime_ns, p.name))

    def due(self):
        autos = self._files(kind='auto')
        if not autos:
            return True
        newest = autos[-1]
        return (utcnow().timestamp() - newest.stat().st_mtime) >= self.hours * 3600

    def _copy_to_external(self, source):
        if self.external_dir is None:
            return None
        if self.external_dir == self.backup_dir:
            raise ValueError('External backup directory must differ from the primary directory')
        self.external_dir.mkdir(parents=True, exist_ok=True)
        destination = self.external_dir / source.name
        temp = self.external_dir / (source.name + '.' + uuid.uuid4().hex + '.partial')
        try:
            shutil.copy2(source, temp)
            inspect_database(temp)
            os.replace(temp, destination)
            return str(destination)
        finally:
            temp.unlink(missing_ok=True)

    def create(self, kind='manual', force=False):
        if kind not in ('manual', 'auto'):
            raise ValueError('Unknown backup kind')
        with self._lock:
            if kind == 'auto' and not force and not self.due():
                return {'created': False, 'reason': 'not_due'}
            inspect_database(self.database)
            self.backup_dir.mkdir(parents=True, exist_ok=True)
            filename = f'monitor_history_{kind}_{utcnow():%Y%m%d_%H%M%S_%f}_{uuid.uuid4().hex[:8]}.db'
            final = self.backup_dir / filename
            temp = self.backup_dir / (filename + '.partial')
            source_conn = None
            target_conn = None
            committed = False
            try:
                source_conn = sqlite3.connect(self.database.as_uri() + '?mode=ro', uri=True, timeout=10)
                target_conn = sqlite3.connect(temp, timeout=10)
                source_conn.backup(target_conn, pages=100, sleep=.05)
                target_conn.close(); target_conn = None
                source_conn.close(); source_conn = None
                inspect_database(temp)
                os.replace(temp, final)
                committed = True
                external_path = None
                external_error = None
                try:
                    external_path = self._copy_to_external(final)
                except Exception as exc:
                    external_error = str(exc)
                    logging.exception('External recovery copy failed')
                self.last_success = utcnow().isoformat(timespec='seconds')
                self.last_error = external_error
                if kind == 'auto':
                    autos = self._files(kind='auto')
                    for old in autos[:-self.keep]:
                        try:
                            old.unlink()
                        except OSError:
                            logging.exception('Could not remove expired backup %s', old)
                return {'created': True, 'path': str(final), 'verified': True,
                        'external_path': external_path, 'external_error': external_error}
            except Exception as exc:
                self.last_error = str(exc)
                logging.exception('Backup creation failed')
                raise
            finally:
                if target_conn is not None:
                    target_conn.close()
                if source_conn is not None:
                    source_conn.close()
                temp.unlink(missing_ok=True)
                # Verified primary backup remains available if external copy failed.

    def verify(self):
        return inspect_database(self.database)

    def status(self):
        with self._lock:
            files = self._files()
            return {'healthy': self.verify()['healthy'], 'backup_count': len(files),
                    'last_backup': datetime.fromtimestamp(files[-1].stat().st_mtime, timezone.utc).isoformat(timespec='seconds') if files else None,
                    'backups': [{'name': p.name, 'size_bytes': p.stat().st_size} for p in files[-20:][::-1]],
                    'backup_directory': str(self.backup_dir),
                    'external_directory': str(self.external_dir) if self.external_dir else None,
                    'last_error': self.last_error, 'due': self.due()}

    def recovery_test(self, backup_path=None):
        """Restore only into a disposable directory; never overwrite live DB."""
        with self._lock:
            if backup_path is None:
                files = self._files()
                if not files:
                    raise FileNotFoundError('No verified backups available for recovery test')
                backup_path = files[-1]
            backup_path = Path(backup_path).resolve()
            if backup_path not in self._files() and (self.external_dir is None or backup_path not in self._files(self.external_dir)):
                raise ValueError('Recovery test accepts only managed backup files')
            original = inspect_database(backup_path)
            with tempfile.TemporaryDirectory(prefix='nsm-recovery-') as tmp:
                restored = Path(tmp) / 'restored.db'
                src = sqlite3.connect(backup_path.as_uri() + '?mode=ro', uri=True)
                dst = sqlite3.connect(restored)
                try:
                    src.backup(dst)
                finally:
                    dst.close(); src.close()
                recovered = inspect_database(restored)
                if original['counts'] != recovered['counts']:
                    raise sqlite3.DatabaseError('Recovered row counts do not match backup')
                return {'passed': True, 'source': str(backup_path), 'counts': recovered['counts']}
