"""Standalone root-owned mount broker. No application imports or shell execution."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor


def checked_text(value,limit=512):
    if not isinstance(value,str) or len(value)>limit or any(ord(char)<32 for char in value):raise ValueError('storage_path')
    return value


def checked_share(value):
    if not re.fullmatch(r'//[A-Za-z0-9][A-Za-z0-9._-]{0,252}/[^/\s,;=\\]+',checked_text(value)):
        raise ValueError('storage_path')
    return value


def run(arguments):
    try:
        result=subprocess.run(arguments,stdin=subprocess.DEVNULL,capture_output=True,timeout=30,
                              env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    except FileNotFoundError:raise ValueError('storage_dependency') from None
    except subprocess.TimeoutExpired:raise ValueError('storage_network') from None
    if result.returncode:
        diagnostic=result.stderr.lower()
        if b'error(13)' in diagnostic or b'permission denied' in diagnostic:raise ValueError('storage_auth')
        if b'read-only' in diagnostic:raise ValueError('storage_readonly')
        if b'unknown filesystem' in diagnostic:raise ValueError('storage_unsupported')
        raise ValueError('storage_network')


class Broker:
    def __init__(self,uid,gid,state,base):
        self.uid=uid;self.gid=gid;self.state=Path(state);self.base=Path(base)
        self.locks={};self.mutex=threading.Lock()

    def target(self,key):
        if not isinstance(key,str) or not re.fullmatch('[0-9a-f]{32}',key):raise ValueError('storage_path')
        target=self.base/key
        if target.is_symlink():raise ValueError('storage_path')
        if not target.exists():target.mkdir(mode=0o000)
        return target

    def mounted(self,target):
        escaped=str(target).replace(' ','\\040')
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            before,after=line.split(' - ',1)
            if before.split()[4]==escaped:
                fields=after.split();return fields[0],fields[1]
        return None

    def connect(self,key):
        target=self.target(key);config=json.loads((self.state/(key+'.json')).read_text())
        if config.get('kind')=='usb':return self.connect_usb(config,target)
        mounted=self.mounted(target)
        if mounted:
            if mounted[0] not in ('cifs','smb3') or mounted[1].lower()!=config['source'].lower():raise ValueError('storage_identity')
            return target
        credentials=self.state/(key+'.credentials')
        options=f'credentials={credentials},vers=3.1.1,nosuid,nodev,noexec,uid={self.uid},gid={self.gid},forceuid,forcegid,file_mode=0600,dir_mode=0700'
        run(['/usr/sbin/mount.cifs',checked_share(config['source']),str(target),'-o',options])
        if not self.mounted(target):raise ValueError('storage_identity')
        return target

    def usb(self,volume_uuid):
        if not isinstance(volume_uuid,str) or not re.fullmatch('[A-Za-z0-9-]{4,80}',volume_uuid):raise ValueError('storage_path')
        result=subprocess.run(['/usr/bin/lsblk','--json','--output','PATH,TYPE,TRAN,UUID,MOUNTPOINTS,RO,FSTYPE'],capture_output=True,text=True,timeout=10,check=True)
        found=[]
        def system(item):
            return any(path in ('/','/boot','/boot/efi','/home','/var','/usr','[SWAP]') for path in item.get('mountpoints') or []) or any(system(child) for child in item.get('children',[]))
        def visit(item,usb=False):
            if system(item):return
            usb=usb or item.get('tran')=='usb'
            if usb and item.get('type')=='part' and item.get('uuid')==volume_uuid:found.append(item)
            for child in item.get('children',[]):visit(child,usb)
        for item in json.loads(result.stdout)['blockdevices']:visit(item)
        if len(found)!=1:raise ValueError('storage_identity')
        return found[0]

    def connect_usb(self,config,target):
        item=self.usb(config['uuid'])
        mounted=[path for path in item.get('mountpoints') or [] if path]
        if item.get('ro'):raise ValueError('storage_readonly')
        if len(mounted)>1:raise ValueError('storage_identity')
        if mounted:return Path(mounted[0])
        fstype=item.get('fstype')
        if fstype not in ('ext4','ext3','ext2','xfs','btrfs','vfat','exfat','ntfs3'):raise ValueError('storage_unsupported')
        options='nosuid,nodev,noexec'
        if fstype in ('vfat','exfat','ntfs3'):options+=f',uid={self.uid},gid={self.gid},umask=0077'
        run(['/usr/bin/mount','-t',fstype,'-o',options,'--','/dev/disk/by-uuid/'+config['uuid'],str(target)])
        return target

    def configure(self,key,request):
        source=checked_share(request.get('source'))
        values={name:checked_text(request.get(name,''),1024) for name in ('username','password','domain')}
        if not values['username'] or not values['password']:raise ValueError('storage_auth')
        if self.mounted(self.target(key)):raise ValueError('busy')
        content=''.join(name+'='+value+'\n' for name,value in values.items())
        path=self.state/(key+'.credentials');temporary=self.state/(key+'.new')
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,'w') as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
            os.replace(temporary,path)
        finally:temporary.unlink(missing_ok=True)
        config=self.state/(key+'.json')
        fd=os.open(config,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w') as stream:json.dump({'source':source},stream);stream.flush();os.fsync(stream.fileno())
        return self.connect(key)

    def handle(self,connection):
        with connection:
            peer=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if peer[1]!=self.uid:return
            connection.settimeout(40)
            try:
                payload=bytearray()
                while not payload.endswith(b'\n'):
                    part=connection.recv(4096)
                    if not part or len(payload)+len(part)>8192:raise ValueError('storage_path')
                    payload.extend(part)
                request=json.loads(payload);key=request.get('key');target=self.target(key)
                with self.mutex:lock=self.locks.setdefault(key,threading.Lock())
                if not lock.acquire(blocking=False):raise ValueError('busy')
                try:
                    action=request.get('action')
                    if action=='configure':target=self.configure(key,request)
                    elif action=='configure_usb':
                        item=self.usb(request.get('uuid'))
                        config=self.state/(key+'.json')
                        fd=os.open(config,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
                        with os.fdopen(fd,'w') as stream:json.dump({'kind':'usb','uuid':item['uuid']},stream);stream.flush();os.fsync(stream.fileno())
                        target=self.connect(key)
                    elif action in ('connect','lease'):target=self.connect(key)
                    elif action=='disconnect':
                        config=json.loads((self.state/(key+'.json')).read_text())
                        if config.get('kind')=='usb':
                            item=self.usb(config['uuid']);mounted=[path for path in item.get('mountpoints') or [] if path]
                            if len(mounted)>1:raise ValueError('storage_identity')
                            if mounted:target=Path(mounted[0])
                        if self.mounted(target):run(['/usr/bin/umount','--',str(target)])
                    else:raise ValueError('storage_path')
                    connection.sendall(json.dumps({'ok':True,'path':str(target)}).encode()+b'\n')
                    if action=='lease':
                        connection.settimeout(None)
                        while connection.recv(1):pass
                finally:lock.release()
            except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as error:
                code=str(error) if isinstance(error,ValueError) and str(error) in ('busy','storage_path','storage_auth','storage_network','storage_identity','storage_readonly','storage_unsupported','storage_dependency') else 'storage_unavailable'
                try:connection.sendall(json.dumps({'ok':False,'code':code}).encode()+b'\n')
                except OSError:pass


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--uid',type=int,required=True);parser.add_argument('--gid',type=int,required=True)
    args=parser.parse_args()
    if os.geteuid()!=0 or args.uid<1000 or args.gid<1:raise SystemExit('Root broker requires a regular configured account')
    os.umask(0o077)
    state=Path('/var/lib')/f'ptm-mount-{args.uid}';base=Path('/mnt')/f'ptm-mount-{args.uid}'
    for path in (state,base):
        if path.is_symlink():raise SystemExit('Unsafe broker directory')
        path.mkdir(exist_ok=True)
        if path.stat().st_uid!=0 or path.stat().st_mode&0o022:raise SystemExit('Unsafe broker directory permissions')
    base.chmod(0o711)
    address=Path('/run')/f'ptm-mount-{args.uid}.sock'
    address.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(address));address.chmod(0o600);os.chown(address,args.uid,args.gid);server.listen(8)
        broker=Broker(args.uid,args.gid,state,base)
        with ThreadPoolExecutor(max_workers=8) as workers:
            while True:
                connection,_=server.accept();workers.submit(broker.handle,connection)


if __name__=='__main__':main()
