"""Authenticated portable metadata export; decrypt fully before inspecting SQLite."""
from contextlib import ExitStack,closing,contextmanager
from pathlib import Path
import hashlib
import json
import os
import sqlite3
import struct
import tempfile
import uuid
import zipfile
from . import projects,migrations
from .backup_storage import BackupError,encrypt,consume,private_dir,read_private,digest_file,relative_name
from .backup_format import canonical,json_load
from .maintenance import atomic_json
from .storage_targets import pinned

MAGIC=b'PTMXFER1'
MAX_BYTES=64*1024**3


def derive(password,salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    if not isinstance(password,str) or not 12<=len(password)<=1024:raise BackupError('transfer_password')
    return Scrypt(salt=salt,length=32,n=2**17,r=8,p=1).derive(password.encode('utf-8'))


def sqlite_copy(source,target):
    with closing(sqlite3.connect(Path(source).as_uri()+'?mode=ro',uri=True)) as src,closing(sqlite3.connect(target)) as dst:
        src.execute('BEGIN')
        src.execute('SELECT count(*) FROM sqlite_master').fetchone()
        src.backup(dst,pages=128)
        migrations.check(dst)
        if migrations.counts(src)!=migrations.counts(dst):raise BackupError('corrupt')
    Path(target).chmod(0o600)


def export(storage_id,password):
    from .backup_storage import project_lock
    with ExitStack() as stack:
        for project in projects.list_projects(include_disabled=True):stack.enter_context(project_lock(project['id']))
        conn=stack.enter_context(projects.registry());conn.execute('BEGIN IMMEDIATE')
        return _export(storage_id,password)


def _export(storage_id,password):
    cfg=projects.base_settings
    private_dir(cfg.temp_dir)
    with tempfile.TemporaryDirectory(prefix='transfer-',dir=cfg.temp_dir) as work:
        work=Path(work);files={};references=[]
        registry=cfg.data_dir/'projects.sqlite'
        sqlite_copy(registry,work/'registry.sqlite')
        files['databases/projects.sqlite']=work/'registry.sqlite'
        with closing(sqlite3.connect(work/'registry.sqlite')) as conn:
            conn.row_factory=sqlite3.Row
            project_rows=[dict(r) for r in conn.execute('SELECT * FROM projects')]
            storage_rows=[dict(r) for r in conn.execute('SELECT * FROM storage_targets')]
            if conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued','running')").fetchone():raise BackupError('busy')
            if conn.execute("SELECT 1 FROM restore_operations WHERE state NOT IN ('committed','rolled_back','failed','superseded')").fetchone():raise BackupError('busy')
            conn.execute('DELETE FROM sessions');conn.execute('DELETE FROM login_limits');conn.execute('DELETE FROM restore_previews')
            conn.commit()
        for project in project_rows:
            source=Path(project['history_path']) if project['history_path'] else cfg.data_dir/'projects'/str(project['id'])/'history.sqlite'
            if not source.is_relative_to(cfg.data_dir) or source.is_symlink():raise BackupError('unsafe_path')
            if not source.exists():continue
            target=work/f'project-{project["id"]}.sqlite';sqlite_copy(source,target)
            files['databases/'+source.relative_to(cfg.data_dir).as_posix()]=target
            with closing(sqlite3.connect(target)) as conn:
                conn.row_factory=sqlite3.Row
                for row in conn.execute('SELECT * FROM backups'):
                    references.append(dict(project_id=project['id'],**dict(row)))
        configuration={key:str(getattr(cfg,key)) for key in ('data_dir','config_dir','backups_dir','content_dir','metadata_dir')}
        configuration['allowed_roots']=[str(p) for p in cfg.allowed_roots]
        configuration['archive_roots']=[str(p) for p in cfg.archive_roots]
        config=work/'configuration.json';atomic_json(config,configuration);files['configuration.json']=config
        manifest=dict(format='ptm-transfer',version=1,created_at=migrations.utcnow(),
                      projects=project_rows,storages=storage_rows,archives_included=False,
                      content_included=False,keys_included=False,smb_passwords_included=False,
                      separate_archives=references,
                      files={name:dict(sha256=digest_file(path),size=path.stat().st_size) for name,path in files.items()})
        payload=work/'payload.zip'
        with zipfile.ZipFile(payload,'w',compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('manifest.json',canonical(manifest))
            for name,path in files.items():archive.write(path,name)
        payload.chmod(0o600)
        salt=os.urandom(16);key=derive(password,salt)
        digest=bytes.fromhex(digest_file(payload));size=payload.stat().st_size
        header=MAGIC+salt+struct.pack('>Q',size)+digest
        with pinned(storage_id,write=True) as (root,_):
            target=private_dir(root/'exports');name=uuid.uuid4().hex+'.ptmx'
            fd,pending=tempfile.mkstemp(prefix='.pending-',dir=target)
            try:
                with os.fdopen(fd,'wb') as destination,payload.open('rb') as source:
                    destination.write(header);encrypt(source,destination,key,header)
                    destination.flush();os.fsync(destination.fileno())
                with inspect(pending,password,cfg.temp_dir):pass
                from .storage_targets import publish,check_active
                check_active()
                publish(Path(pending),target/name)
                from .backup_storage import fsync_dir
                fsync_dir(target)
            finally:Path(pending).unlink(missing_ok=True)
        return dict(storage_id=storage_id,path='exports/'+name,manifest=manifest)


@contextmanager
def inspect(path,password,temp_dir):
    private_dir(temp_dir)
    with tempfile.TemporaryDirectory(prefix='transfer-preview-',dir=temp_dir) as work:
        work=Path(work);payload=work/'payload.zip'
        try:
            with read_private(path) as source:
                header=source.read(64)
                if len(header)!=64 or header[:8]!=MAGIC:raise BackupError('corrupt')
                size=struct.unpack('>Q',header[24:32])[0]
                if size>MAX_BYTES:raise BackupError('format')
                key=derive(password,header[8:24])
                with payload.open('xb') as sink:
                    payload.chmod(0o600)
                    consume(source,os.fstat(source.fileno()).st_size-64,key,header,header[32:64].hex(),size,sink=sink)
            with zipfile.ZipFile(payload) as archive:
                members=archive.infolist();names=[item.filename for item in members]
                if len(names)>10002 or len(names)!=len(set(names)) or 'manifest.json' not in names:raise BackupError('format')
                for item in members:
                    relative_name(item.filename)
                    if item.compress_type!=zipfile.ZIP_STORED or item.is_dir() or item.file_size>MAX_BYTES:raise BackupError('format')
                if archive.getinfo('manifest.json').file_size>16*1024**2:raise BackupError('format')
                manifest=json_load(archive.read('manifest.json'))
                if manifest.get('format')!='ptm-transfer' or manifest.get('version')!=1:raise BackupError('format')
                if set(manifest['files'])!=set(names)-{'manifest.json'}:raise BackupError('corrupt')
                for name,record in manifest['files'].items():
                    target=work/'checked'/relative_name(name);target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                    with archive.open(name) as src,target.open('xb') as dst:
                        target.chmod(0o600)
                        consume(src,archive.getinfo(name).file_size,None,b'',record['sha256'],record['size'],sink=dst)
                    if name.startswith('databases/'):
                        with closing(sqlite3.connect(target.as_uri()+'?mode=ro',uri=True)) as conn:
                            migrations.check(conn)
                            kind,version=conn.execute('SELECT kind,version FROM schema_info WHERE id=1').fetchone()
                            if kind not in migrations.MIGRATIONS or version>migrations.MIGRATIONS[kind][-1][0] or version!=conn.execute('PRAGMA user_version').fetchone()[0]:raise BackupError('format')
                yield manifest,work/'checked'
        except BackupError:raise
        except (KeyError,ValueError,TypeError,zipfile.BadZipFile,sqlite3.DatabaseError):raise BackupError('corrupt') from None


def import_metadata(path,password,cfg,project_paths,storage_paths,confirmation,reservation_id=None):
    from .lifecycle import guard
    from .maintenance import checkpoint,verify_checkpoint,recover,sync_directory
    from .filesystem import validate_project,open_directory
    import shutil
    if confirmation!='IMPORT':raise BackupError('confirm')
    with inspect(path,password,cfg.temp_dir) as (manifest,checked):
        registry=checked/'databases/projects.sqlite'
        with closing(sqlite3.connect(registry)) as conn:
            conn.row_factory=sqlite3.Row
            conn.execute('PRAGMA foreign_keys=ON')
            for project in conn.execute('SELECT * FROM projects').fetchall():
                source=project_paths.get(str(project['id']))
                if source is None:raise BackupError('storage_path')
                source=validate_project(source,cfg)
                conn.execute('UPDATE projects SET path=?,history_path=?,backup_path=?,report_path=? WHERE id=?',
                             (str(source),str(cfg.data_dir/'projects'/str(project['id'])/'history.sqlite'),str(cfg.backups_dir/'projects'/str(project['id'])),str(cfg.reports_dir/'projects'/str(project['id'])),project['id']))
            for storage in conn.execute('SELECT * FROM storage_targets').fetchall():
                mapped=storage_paths.get(str(storage['id']))
                if mapped:
                    from .filesystem import absolute,forbidden,inside
                    mapped=absolute(mapped)
                    if forbidden(mapped) and not (storage['kind']=='usb' and inside(mapped,Path('/run/media'))):raise BackupError('storage_path')
                    protected=(cfg.app_root,cfg.config_dir,cfg.data_dir,cfg.content_dir,cfg.temp_dir,*[Path(value) for value in project_paths.values()])
                    if any(inside(mapped,Path(value)) or inside(Path(value),mapped) for value in protected):raise BackupError('storage_path')
                    with open_directory(mapped):pass
                    conn.execute('UPDATE storage_targets SET path=?,enabled=0,broker_key=? WHERE id=?',(str(Path(mapped)),'',storage['id']))
                else:conn.execute('UPDATE storage_targets SET enabled=0,broker_key=? WHERE id=?',('',storage['id']))
            conn.execute('DELETE FROM storage_roots')
            conn.execute('DELETE FROM sessions');conn.execute('DELETE FROM login_limits');conn.execute('DELETE FROM restore_previews')
            conn.commit();conn.row_factory=None;migrations.check(conn)
        file_map={}
        old_configuration=json.loads((checked/'configuration.json').read_text())
        for item in manifest['projects']:
            old=Path(item['history_path']) if item['history_path'] else Path(old_configuration['data_dir'])/'projects'/str(item['id'])/'history.sqlite'
            old_root=Path(old_configuration['data_dir'])
            relative=old.relative_to(old_root)
            name='databases/'+relative.as_posix()
            if name in manifest['files']:
                file_map[name]=f'projects/{item["id"]}/history.sqlite'
                with closing(sqlite3.connect(checked/name)) as conn:
                    for bid,archive in conn.execute('SELECT id,archive_path FROM backups WHERE storage_id IS NULL').fetchall():
                        archive=Path(archive);old_backups=Path(old_configuration['backups_dir'])
                        if archive.is_relative_to(old_backups):
                            conn.execute('UPDATE backups SET archive_path=? WHERE id=?',(str(cfg.backups_dir/archive.relative_to(old_backups)),bid))
                    conn.commit();migrations.check(conn)
        file_map['databases/projects.sqlite']='projects.sqlite'
        with guard(cfg.data_dir,exclusive=True):
            backup=cfg.migrations_dir/('before-import-'+uuid.uuid4().hex)
            checkpoint(cfg,backup);verify_checkpoint(backup)
            journal=cfg.data_dir.parent/'transfer-journal.json'
            if journal.exists():
                pending=json.loads(journal.read_text())
                if pending.get('phase')!='complete' and not (reservation_id and pending.get('phase')=='reserved' and pending.get('plan_id')==reservation_id):raise BackupError('interrupted')
            created=[]
            atomic_json(journal,dict(phase='applying',backup=str(backup),created=created))
            try:
                for source_name,target_name in file_map.items():
                    target=cfg.data_dir/relative_name(target_name);private_dir(target.parent)
                    if not target.exists():
                        created.append(target_name)
                        atomic_json(journal,dict(phase='applying',backup=str(backup),created=created))
                    for suffix in ('-wal','-shm','-journal'):
                        Path(str(target)+suffix).unlink(missing_ok=True)
                    fd,temporary=tempfile.mkstemp(prefix='.import-',dir=target.parent)
                    try:
                        with os.fdopen(fd,'wb') as dst,(checked/source_name).open('rb') as src:
                            shutil.copyfileobj(src,dst);dst.flush();os.fsync(dst.fileno())
                        os.replace(temporary,target);sync_directory(target.parent)
                        if digest_file(target)!=digest_file(checked/source_name):raise BackupError('corrupt')
                        with closing(sqlite3.connect(target.as_uri()+'?mode=ro',uri=True)) as conn:migrations.check(conn)
                    finally:Path(temporary).unlink(missing_ok=True)
                atomic_json(journal,dict(phase='complete',backup=str(backup),created=created))
            except BaseException:
                recover(cfg,backup)
                for relative in created:(cfg.data_dir/relative).unlink(missing_ok=True)
                atomic_json(journal,dict(phase='complete',backup=str(backup),rolled_back=True))
                raise
        return dict(projects=len(manifest['projects']),backup=str(backup),archives_included=False)


def recover_import(cfg):
    from .lifecycle import guard
    from .maintenance import recover,verify_checkpoint
    with guard(cfg.data_dir,exclusive=True):
        journal=cfg.data_dir.parent/'transfer-journal.json'
        state=json.loads(journal.read_text())
        if state.get('phase')=='reserved':
            (cfg.data_dir.parent/'import-reservation.json').unlink(missing_ok=True)
            atomic_json(journal,dict(phase='complete',rolled_back=True));return
        backup=Path(state['backup'])
        if backup.is_symlink() or backup.parent!=cfg.migrations_dir or not backup.name.startswith('before-import-'):raise BackupError('unsafe_path')
        verify_checkpoint(backup);recover(cfg,backup)
        for name in state.get('created',[]):
            target=cfg.data_dir/relative_name(name)
            target.unlink(missing_ok=True)
        atomic_json(journal,dict(phase='complete',backup=str(backup),rolled_back=True))
        (cfg.data_dir.parent/'import-reservation.json').unlink(missing_ok=True)
