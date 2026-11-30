"""Unprivileged client: credentials travel over a peer-authenticated local socket."""
from contextlib import contextmanager
from contextvars import ContextVar
import json
import os
from pathlib import Path
import socket
import stat
import struct
from .backup_storage import BackupError

LEASES=ContextVar('storage_mount_leases',default={})


@contextmanager
def request(action,key,**values):
    if action=='lease' and key in LEASES.get():
        yield LEASES.get()[key];return
    with _request(action,key,**values) as result:
        token=LEASES.set({**LEASES.get(),key:result}) if action=='lease' else None
        try:yield result
        finally:
            if token is not None:LEASES.reset(token)


@contextmanager
def _request(action,key,**values):
    address=Path('/run')/f'ptm-mount-{os.geteuid()}.sock'
    try:
        status=address.lstat()
        if not stat.S_ISSOCK(status.st_mode) or status.st_uid!=os.geteuid() or status.st_mode&0o077:raise BackupError('storage_broker')
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(40);connection.connect(str(address))
            peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if peer[1]!=0:raise BackupError('storage_broker')
            connection.sendall(json.dumps(dict(action=action,key=key,**values)).encode()+b'\n')
            data=bytearray()
            while not data.endswith(b'\n'):
                part=connection.recv(4096)
                if not part or len(data)+len(part)>8192:raise BackupError('storage_broker')
                data.extend(part)
            result=json.loads(data)
            if not result.get('ok'):
                code=result.get('code')
                if code not in ('busy','storage_path','storage_auth','storage_network','storage_identity','storage_readonly','storage_unsupported','storage_dependency'):code='storage_unavailable'
                raise BackupError(code)
            yield result
    except BackupError:raise
    except (OSError,ValueError):raise BackupError('storage_broker') from None
