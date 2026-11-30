"""Explicit owner-confirmed import across the existing lifecycle stop/start boundary."""
import json
import os
from pathlib import Path
import re
import sys
import time
from . import projects,installation,auth
from .backup_storage import read_private,digest_file,BackupError
from .storage_targets import pinned
from .data_transfer import import_metadata,inspect
from .maintenance import atomic_json


def run(plan_id,password):
    if not re.fullmatch('[0-9a-f]{32}',plan_id):raise BackupError('policy')
    cfg=projects.base_settings;plan_file=cfg.temp_dir/'import-plans'/plan_id
    with read_private(plan_file) as stream:plan=json.load(stream)
    prefix=cfg.config_dir.parent
    if prefix/'state'!=cfg.data_dir or not (prefix/'installation.json').exists():raise BackupError('policy')
    installation.layout(prefix)
    with projects.registry() as conn:principal=auth._lookup(conn,plan['session_digest'])
    if not principal or principal['role']!='administrator':raise BackupError('access')
    with pinned(plan['storage_id']) as (root,_):
        archive=root/plan['relative_path']
        if digest_file(archive)!=plan['sha256']:raise BackupError('corrupt')
        with inspect(archive,password,cfg.temp_dir):pass
        time.sleep(1)
        was_running=False;marker=prefix/'import-reservation.json';journal=prefix/'transfer-journal.json'
        try:
            with projects.registry() as conn:
                conn.execute('BEGIN IMMEDIATE')
                if marker.exists():raise BackupError('busy')
                if conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued','running')").fetchone():raise BackupError('busy')
                if conn.execute("SELECT 1 FROM restore_operations WHERE state NOT IN ('committed','rolled_back','failed','superseded')").fetchone():raise BackupError('busy')
                if journal.exists() and json.loads(journal.read_text()).get('phase')!='complete':raise BackupError('interrupted')
                atomic_json(journal,dict(phase='reserved',plan_id=plan_id))
                atomic_json(marker,dict(plan_id=plan_id))
            was_running=installation.stop(prefix)
            result=import_metadata(archive,password,cfg,plan['project_paths'],plan['storage_paths'],'IMPORT',reservation_id=plan_id)
            atomic_json(plan_file.with_suffix('.result'),dict(ok=True,**result))
        except BaseException:
            atomic_json(plan_file.with_suffix('.result'),dict(ok=False))
            raise
        finally:
            if marker.exists() and json.loads(marker.read_text()).get('plan_id')==plan_id:
                if journal.exists() and json.loads(journal.read_text()).get('phase')=='reserved':atomic_json(journal,dict(phase='complete',failed=True))
                marker.unlink(missing_ok=True)
            plan_file.unlink(missing_ok=True)
            if was_running:installation.start(prefix)


if __name__=='__main__':
    try:run(sys.argv[1],sys.stdin.buffer.read(4097).decode('utf-8'))
    except BaseException as error:
        if len(sys.argv)>1 and re.fullmatch('[0-9a-f]{32}',sys.argv[1]):
            path=projects.base_settings.temp_dir/'import-plans'/(sys.argv[1]+'.result')
            try:atomic_json(path,dict(ok=False,error_code=error.code if isinstance(error,BackupError) else 'internal'))
            except OSError:pass
        sys.exit(1)
