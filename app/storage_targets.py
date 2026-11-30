"""Registered destinations and pinned Linux mount capabilities."""
from contextlib import contextmanager
from pathlib import Path
import json
import os
import re
import secrets
import shutil
import stat
from contextvars import ContextVar
from . import projects
from .backup_storage import BackupError, private_dir, relative_name
from .filesystem import absolute, inside, open_directory, private_fd, forbidden
from .migrations import utcnow

GUARDS=ContextVar('active_storage_guards',default=())


def check_active():
    for check in GUARDS.get():check()


def smb_source(value):
    value=value.replace('\\','/')
    match=re.fullmatch(r'//([A-Za-z0-9][A-Za-z0-9._-]{0,252})/([^/\s,;=]+)(?:/(.*))?',value)
    if not match:raise BackupError('storage_path')
    source='//'+match[1].lower()+'/'+match[2]
    subpath=match[3] or ''
    if subpath:relative_name(subpath)
    return source,subpath


def publish(source,destination):
    import ctypes
    if source.parent!=destination.parent:raise BackupError('unsafe_path')
    with open_directory(source.parent) as directory:
        libc=ctypes.CDLL(None,use_errno=True)
        function=getattr(libc,'renameat2',None)
        if function is None:raise BackupError('storage_unsupported')
        function.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
        function.restype=ctypes.c_int
        if function(directory,os.fsencode(source.name),directory,os.fsencode(destination.name),1):
            import errno
            error=ctypes.get_errno()
            if error in (errno.ENOSYS,errno.EINVAL,errno.EOPNOTSUPP):raise BackupError('storage_unsupported')
            raise OSError(error,os.strerror(error))
        os.fsync(directory)


def mount_table():
    rows=[]
    def decode(value):
        return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),value)
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        before,after=line.split(' - ',1);left=before.split();right=after.split()
        rows.append(dict(id=int(left[0]),device=left[2],root=decode(left[3]),
                         path=decode(left[4]),options=left[5].split(','),
                         fstype=right[0],source=decode(right[1])))
    return rows


def fd_mount_id(fd):
    for line in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines():
        if line.startswith('mnt_id:'):return int(line.split(':',1)[1])
    raise BackupError('storage_unavailable')


def roots():
    with projects.registry() as conn:
        return [Path(r[0]) for r in conn.execute('SELECT path FROM storage_roots ORDER BY path')]


def add_root(value,conn=None):
    path=absolute(Path(value).expanduser())
    if forbidden(path) or path in (Path('/mnt'),Path('/media')):
        if path not in (Path('/mnt'),Path('/media')):raise BackupError('storage_path')
    with open_directory(path):pass
    if path.resolve()!=path:raise BackupError('storage_path')
    if conn is None:
        with projects.registry() as connection:return add_root(value,connection)
    conn.execute('INSERT OR IGNORE INTO storage_roots VALUES(?)',(str(path),))


def rows():
    with projects.registry() as conn:
        return [dict(r) for r in conn.execute('SELECT * FROM storage_targets ORDER BY name,id')]


def get(storage_id):
    with projects.registry() as conn:
        row=conn.execute('SELECT * FROM storage_targets WHERE id=?',(storage_id,)).fetchone()
    if not row:raise BackupError('storage_unavailable')
    return dict(row)


def register(name,path,kind='folder',source='',volume_uuid='',subpath='',conn=None,replace_id=None):
    if not name.strip() or len(name)>200 or kind not in ('folder','smb','usb'):raise BackupError('policy')
    path=absolute(Path(path).expanduser())
    if subpath:relative_name(subpath)
    if kind=='folder' and not any(inside(path,r) for r in roots()):raise BackupError('storage_path')
    if forbidden(path) and not (kind=='usb' and inside(path,Path('/run/media'))):raise BackupError('storage_path')
    for project in projects.list_projects(include_disabled=True):
        project_path=Path(project['path'])
        if inside(path,project_path) or inside(project_path,path):raise BackupError('storage_path')
    cfg=projects.base_settings
    for protected in (cfg.app_root,cfg.config_dir,cfg.data_dir,cfg.content_dir,cfg.temp_dir):
        if inside(path,protected) or inside(protected,path):raise BackupError('storage_path')
    if kind=='smb':
        source,embedded=smb_source(source)
        if embedded:raise BackupError('storage_path')
    if kind=='usb' and not re.fullmatch(r'[A-Za-z0-9-]{4,80}',volume_uuid):raise BackupError('storage_path')
    with open_directory(path) as fd:
        mount=next((m for m in mount_table() if m['id']==fd_mount_id(fd)),None)
        if mount is None:raise BackupError('storage_unavailable')
        if kind=='smb' and (mount['fstype'] not in ('cifs','smb3') or mount['source'].lower()!=source.lower() or mount['path']!=str(path)):
            raise BackupError('storage_identity')
        if kind=='usb':
            device=Path('/dev/disk/by-uuid')/volume_uuid
            if not device.exists() or not stat.S_ISBLK(device.stat().st_mode) or os.major(device.stat().st_rdev)!=int(mount['device'].split(':')[0]) or os.minor(device.stat().st_rdev)!=int(mount['device'].split(':')[1]):
                raise BackupError('storage_identity')
        root_identity=json.dumps([mount['device'],mount['source'],mount['root'],mount['fstype']])
    if conn is None:
        with projects.registry() as connection:
            return register(name,path,kind,source,volume_uuid,subpath,connection,replace_id)
    if replace_id is not None:
        old=conn.execute('SELECT kind FROM storage_targets WHERE id=?',(replace_id,)).fetchone()
        if not old or old['kind']!=kind:raise BackupError('policy')
        if conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued','running') AND (storage_id=? OR task IN ('restore','restore_undo'))",(replace_id,)).fetchone():raise BackupError('busy')
        conn.execute('UPDATE storage_targets SET name=?,path=?,source=?,volume_uuid=?,subpath=?,identity=?,enabled=1 WHERE id=?',
                     (name.strip(),str(path),source,volume_uuid,subpath,root_identity,replace_id))
        return replace_id
    return conn.execute('INSERT INTO storage_targets(name,kind,path,source,volume_uuid,subpath,identity,created_at) VALUES(?,?,?,?,?,?,?,?)',
                        (name.strip(),kind,str(path),source,volume_uuid,subpath,root_identity,utcnow())).lastrowid


@contextmanager
def pinned(storage_id,write=False):
    row=get(storage_id)
    if not row['enabled']:raise BackupError('storage_unavailable')
    from contextlib import ExitStack
    from .mount_client import request
    with ExitStack() as stack:
        if row['broker_key']:
            result=stack.enter_context(request('lease',row['broker_key']))
            if result['path']!=row['path']:
                if row['kind']!='usb':raise BackupError('storage_identity')
                row=dict(row,path=result['path'])
        with _pinned(row,write) as result:yield result


@contextmanager
def _pinned(row,write=False):
    try:
        with open_directory(row['path']) as root:
            mount_id=fd_mount_id(root)
            mount=next((m for m in mount_table() if m['id']==mount_id),None)
            expected=json.loads(row['identity'])
            actual=[mount['device'],mount['source'],mount['root'],mount['fstype']] if mount else None
            if mount is None or (expected[2:]!=actual[2:] if row['kind']=='usb' else expected!=actual):
                raise BackupError('storage_identity')
            if row['kind'] in ('smb','usb') and mount['path']!=row['path']:raise BackupError('storage_identity')
            if row['kind']=='usb':
                device=Path('/dev/disk/by-uuid')/row['volume_uuid']
                if not device.exists() or not stat.S_ISBLK(device.stat().st_mode) or f'{os.major(device.stat().st_rdev)}:{os.minor(device.stat().st_rdev)}'!=mount['device']:
                    raise BackupError('storage_identity')
            if write and 'ro' in mount['options']:raise BackupError('storage_readonly')
            fd=os.dup(root)
            try:
                for component in Path(row['subpath']).parts:
                    child=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                    os.close(fd);fd=child
                    if fd_mount_id(fd)!=mount_id:raise BackupError('storage_identity')
                if write:
                    try:os.mkdir('ProjectTimeMachine',mode=0o700,dir_fd=fd)
                    except FileExistsError:pass
                child=os.open('ProjectTimeMachine',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd);fd=child
                if fd_mount_id(fd)!=mount_id:raise BackupError('storage_identity')
                st=os.fstat(fd)
                with private_fd(fd,Path(row['path'])/row['subpath']/'ProjectTimeMachine',[st.st_dev,st.st_ino],shared_storage=True) as path:
                    root_stat=os.fstat(root)
                    def check():
                        if not any(m['id']==mount_id for m in mount_table()):raise BackupError('storage_unavailable')
                        try:
                            with open_directory(row['path']) as current:
                                current_stat=os.fstat(current)
                                if fd_mount_id(current)!=mount_id or (current_stat.st_dev,current_stat.st_ino)!=(root_stat.st_dev,root_stat.st_ino):raise BackupError('storage_identity')
                        except OSError:raise BackupError('storage_unavailable') from None
                    token=GUARDS.set((*GUARDS.get(),check))
                    try:yield path,row
                    finally:GUARDS.reset(token)
            finally:os.close(fd)
    except BackupError:raise
    except PermissionError:raise BackupError('storage_permissions') from None
    except OSError as error:
        import errno
        code='space' if error.errno==errno.ENOSPC else 'storage_readonly' if error.errno==errno.EROFS else 'storage_unavailable'
        raise BackupError(code) from None


def probe(storage_id):
    with pinned(storage_id,write=True) as (path,row):
        payload=secrets.token_bytes(32);name='.probe-'+secrets.token_hex(16)
        with open_directory(path) as fd:
            handle=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            try:
                os.write(handle,payload);os.fsync(handle);os.lseek(handle,0,os.SEEK_SET)
                if os.read(handle,33)!=payload:raise BackupError('storage_io')
            finally:os.close(handle);os.unlink(name,dir_fd=fd)
            os.fsync(fd)
        return shutil.disk_usage(path).free


@contextmanager
def destination(storage_id,project_id):
    with pinned(storage_id,write=True) as (path,row):
        target=private_dir(path/'projects'/str(project_id))
        yield target,row


@contextmanager
def archive_path(record):
    if not record.get('storage_id'):
        yield Path(record['archive_path']);return
    relative=relative_name(record['storage_relpath'])
    with pinned(record['storage_id']) as (root,row):
        yield root/relative


def connect_smb(name,source,username,password,domain='',subpath='',storage_id=None):
    from .mount_client import request
    source,embedded=smb_source(source)
    if embedded and subpath:raise BackupError('storage_path')
    subpath=subpath or embedded
    if subpath:relative_name(subpath)
    old=get(storage_id) if storage_id else None
    key=old['broker_key'] if old and old['broker_key'] else secrets.token_hex(16)
    with request('configure',key,source=source,username=username,password=password,domain=domain) as result:
        storage_id=register(name,result['path'],'smb',source=source,subpath=subpath,replace_id=storage_id)
    with projects.registry() as conn:conn.execute('UPDATE storage_targets SET broker_key=? WHERE id=?',(key,storage_id))
    probe(storage_id)
    return storage_id


def connect_usb(name,volume_uuid,subpath=''):
    from .mount_client import request
    import hashlib
    key=hashlib.sha256(('usb:'+volume_uuid).encode()).hexdigest()[:32]
    old=next((row for row in rows() if row['kind']=='usb' and row['volume_uuid']==volume_uuid),None)
    with request('configure_usb',key,uuid=volume_uuid) as result:
        storage_id=register(name,result['path'],'usb',volume_uuid=volume_uuid,subpath=subpath,replace_id=old['id'] if old else None)
    with projects.registry() as conn:conn.execute('UPDATE storage_targets SET broker_key=? WHERE id=?',(key,storage_id))
    probe(storage_id)
    return storage_id
