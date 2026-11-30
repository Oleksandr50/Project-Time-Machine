from pathlib import Path
from unittest.mock import patch
import io
import os
import unittest
from test_stage4 import BackupFixture
from app import backups,db,jobs,projects,storage_targets as storage
from app.backup_storage import BackupError
from test_stage2 import PASSWORD
from test_stage5 import RestoreFixture


class StorageTests(BackupFixture):
    def target(self):
        path=self.root/'destination';path.mkdir()
        storage.add_root(str(path))
        return storage.register('Lab destination',str(path)),path

    def test_full_incremental_roundtrip_and_relative_records(self):
        sid,path=self.target();self.assertGreater(storage.probe(sid),0)
        full=self.create(storage_id=sid)
        (self.source/'code.py').write_text('changed')
        child=self.create('incremental',storage_id=sid)
        self.assertEqual(self.content(full['point_id'],'code.py'),b'def sample():\n    return 1\n')
        self.assertEqual(self.content(child['point_id'],'code.py'),b'changed')
        with db.db_conn() as conn:
            row=dict(conn.execute('SELECT * FROM backups WHERE id=?',(full['backup_id'],)).fetchone())
        self.assertEqual(row['storage_id'],sid)
        self.assertEqual(row['storage_relpath'],f'projects/{self.pid}/engine-v1/{full["point_id"]}.ptm')
        self.assertNotIn('/proc/',row['archive_path'])
        self.assertFalse(list(path.rglob('.pending-*')))

    def test_shared_directory_and_archive_modes_do_not_require_chmod(self):
        sid,path=self.target();managed=path/'ProjectTimeMachine';managed.mkdir(mode=0o755);managed.chmod(0o755)
        self.assertGreater(storage.probe(sid),0)
        full=self.create(storage_id=sid)
        from app.storage_targets import archive_path
        with db.db_conn() as conn:row=dict(conn.execute('SELECT * FROM backups WHERE id=?',(full['backup_id'],)).fetchone())
        with archive_path(row) as archive:archive.chmod(0o755)
        self.assertEqual(self.content(full['point_id'],'code.py'),(self.source/'code.py').read_bytes())
        (self.source/'code.py').write_text('incremental change')
        child=self.create('incremental',storage_id=sid)
        self.assertEqual(self.content(child['point_id'],'code.py'),b'incremental change')
        self.assertEqual(managed.stat().st_mode&0o777,0o755)

    def test_shared_capability_does_not_relax_local_storage_or_restore_workspace(self):
        from app.filesystem import private_fd,open_directory
        from app.backup_storage import private_dir,read_private
        sid,path=self.target();managed=path/'ProjectTimeMachine';managed.mkdir();managed.chmod(0o755)
        with open_directory(managed) as directory:
            identity=os.fstat(directory)
            with self.assertRaisesRegex(ValueError,'restore_workspace'):
                with private_fd(directory,managed,[identity.st_dev,identity.st_ino]):pass
        with self.assertRaisesRegex(BackupError,'storage_permissions'):private_dir(managed)
        local=self.root/'local-secret';local.write_bytes(b'local');local.chmod(0o644)
        with storage.pinned(sid):
            with self.assertRaisesRegex(BackupError,'storage_permissions'):
                with read_private(local):pass
        with self.assertRaises(OSError):
            with open_directory('/proc/self/fd/999999/ProjectTimeMachine'):pass

    def test_mount_identity_loss_fails_before_creating_data(self):
        sid,path=self.target()
        with patch.object(storage,'mount_table',return_value=[]):
            with self.assertRaisesRegex(BackupError,'storage_identity'):self.create(storage_id=sid)
        self.assertEqual(list(path.iterdir()),[])

    def test_nested_mount_is_rejected(self):
        from app.filesystem import open_directory
        sid,path=self.target();storage.probe(sid)
        with open_directory(path) as fd:mount_id=storage.fd_mount_id(fd)
        with patch.object(storage,'fd_mount_id',side_effect=[mount_id,mount_id+10000]):
            with self.assertRaisesRegex(BackupError,'storage_identity'):storage.probe(sid)

    def test_full_destination_and_interrupted_write_do_not_succeed(self):
        import errno
        from collections import namedtuple
        sid,path=self.target()
        with patch('app.backup_storage.shutil.disk_usage',return_value=namedtuple('Usage','total used free')(100,100,0)):
            with self.assertRaisesRegex(BackupError,'space'):self.create(storage_id=sid)
        jid=jobs.enqueue(self.pid,1,storage_id=sid)
        with patch('app.backups.write_package',side_effect=OSError(errno.ENOSPC,'synthetic full disk')):jobs.execute(jid)
        row=next(item for item in jobs.job_rows(self.pid) if item['id']==jid)
        self.assertEqual((row['state'],row['error_code']),('failed','space'))
        self.assertEqual(backups.points(),[]);self.assertFalse(list(path.rglob('.pending-*')))

    def test_replaced_destination_never_receives_archive_or_success_record(self):
        sid,path=self.target();moved=path.with_name('detached')
        def detach():
            if path.exists() and not moved.exists():path.rename(moved);path.mkdir()
        with self.assertRaisesRegex(BackupError,'storage_identity'):
            self.create(storage_id=sid,tick=detach)
        self.assertEqual(list(path.iterdir()),[])
        self.assertEqual(backups.points(),[])

    def test_publication_does_not_overwrite_existing_file(self):
        path=self.root/'publication';path.mkdir()
        source=path/'.pending';source.write_bytes(b'new')
        target=path/'complete';target.write_bytes(b'existing')
        with self.assertRaises(FileExistsError):storage.publish(source,target)
        self.assertEqual(target.read_bytes(),b'existing')
        target.unlink();storage.publish(source,target)
        self.assertEqual(target.read_bytes(),b'new');self.assertFalse(source.exists())

    def test_sqlite_backup_captures_committed_wal_only(self):
        from app.data_transfer import sqlite_copy
        import sqlite3
        source=self.root/'wal.sqlite';target=self.root/'copied.sqlite'
        conn=sqlite3.connect(source)
        try:
            conn.execute('PRAGMA journal_mode=WAL');conn.execute('CREATE TABLE sample(value)')
            conn.execute('INSERT INTO sample VALUES(1)');conn.commit()
            conn.execute('INSERT INTO sample VALUES(2)')
            sqlite_copy(source,target)
            copy=sqlite3.connect(target)
            self.assertEqual(copy.execute('SELECT * FROM sample').fetchall(),[(1,)]);copy.close()
        finally:conn.close()

    def test_import_reservation_blocks_queue_and_mutating_http(self):
        marker=projects.base_settings.data_dir.parent/'import-reservation.json';marker.write_text('{}')
        with self.assertRaisesRegex(BackupError,'busy'):jobs.enqueue(self.pid,1)
        response=self.post(self.admin,f'/actions/backup?project_id={self.pid}',{})
        self.assertEqual(response.status_code,503)

    def test_reserved_import_recovery_leaves_existing_history_unchanged(self):
        from app.data_transfer import recover_import
        from app.maintenance import atomic_json
        import hashlib
        before=hashlib.sha256(self.cfg.db_path.read_bytes()).hexdigest()
        cfg=projects.base_settings
        atomic_json(cfg.data_dir.parent/'transfer-journal.json',dict(phase='reserved',plan_id='a'*32))
        atomic_json(cfg.data_dir.parent/'import-reservation.json',dict(plan_id='a'*32))
        recover_import(cfg)
        self.assertEqual(hashlib.sha256(self.cfg.db_path.read_bytes()).hexdigest(),before)
        self.assertFalse((cfg.data_dir.parent/'import-reservation.json').exists())

    def test_symlink_and_unapproved_folder_rejected(self):
        path=self.root/'destination';path.mkdir()
        with self.assertRaisesRegex(BackupError,'storage_path'):storage.register('bad',str(path))
        storage.add_root(str(path));link=path/'link';link.symlink_to(self.source)
        with self.assertRaises((BackupError,OSError)):storage.register('bad',str(link))

    def test_offline_then_reconnected_archive(self):
        sid,path=self.target();full=self.create(storage_id=sid)
        other=path.with_name('offline');path.rename(other)
        with self.assertRaisesRegex(BackupError,'storage_unavailable'):self.content(full['point_id'],'code.py')
        other.rename(path)
        self.assertTrue(self.content(full['point_id'],'code.py'))

    def test_schedule_and_manual_job_keep_destination(self):
        sid,path=self.target()
        jid=jobs.enqueue(self.pid,1,storage_id=sid)
        self.assertTrue(jobs.execute(jid));self.assertEqual(jobs.job_rows(self.pid)[0]['state'],'succeeded')
        jobs.schedule(self.pid,1,'backup','full',86400,True,storage_id=sid)
        jobs.due(10**10)
        with projects.registry() as conn:
            row=conn.execute('SELECT storage_id FROM jobs WHERE schedule_id IS NOT NULL').fetchone()
        self.assertEqual(row[0],sid)

    def test_external_archive_download_and_confirmed_deletion(self):
        from app import deletions
        sid,path=self.target();full=self.create(storage_id=sid)
        response=self.admin.get(f'/backups/download?project_id={self.pid}&id={full["backup_id"]}')
        self.assertEqual(response.status_code,200)
        import hashlib
        self.assertEqual(hashlib.sha256(response.content).hexdigest(),full['sha256'])
        from app import auth
        user=auth.session(self.admin.cookies.get(auth.COOKIE))
        archive=deletions.archive_row(full['backup_id']);project=projects.get_project(self.pid)
        token=deletions.issue(user,project,archive)
        deletions.delete_archive(self.pid,full['backup_id'],user,token,str(full['backup_id']))
        self.assertFalse(Path(full['archive_path']).exists());self.assertEqual(backups.points(),[])

    def test_smb_parsing_rejects_traversal_and_injection(self):
        self.assertEqual(storage.smb_source(r'\\nas\backups\PTM'),('//nas/backups','PTM'))
        for value in ('//nas/share/../outside','//nas/share,username=bad','//-o/share','not-smb'):
            with self.assertRaises(BackupError):storage.smb_source(value)

    def test_settings_routes_csrf_roles_and_destination_selection(self):
        path=self.root/'web-storage';path.mkdir()
        self.assertEqual(self.post(self.admin,'/settings/storages/root',dict(path=str(path),current_password=PASSWORD)).status_code,303)
        response=self.post(self.admin,'/settings/storages/add',dict(name='Web folder',path=str(path),current_password=PASSWORD))
        self.assertEqual(response.status_code,303,response.text)
        page=self.admin.get('/settings/storages');self.assertEqual(page.status_code,200,page.text)
        self.assertIn('Web folder',page.text)
        self.assertIn('Web folder',self.admin.get(f'/backups?project_id={self.pid}').text)
        self.create_user();client=self.client();self.signin(client,'reader','User-password-unique-2026')
        self.assertEqual(client.get('/settings/storages').status_code,403)
        self.assertEqual(self.admin.post('/settings/storages/probe',data={'storage_id':1}).status_code,403)

    def test_export_wal_wrong_password_and_tampering(self):
        from app import data_transfer
        sid,path=self.target();self.create()
        jobs.schedule(self.pid,1,'backup','full',86400,True,storage_id=sid)
        result=data_transfer.export(sid,'Lab-export-password-2026')
        archive=path/'ProjectTimeMachine'/result['path'];original=archive.read_bytes()
        self.assertNotIn(b'PRIVATE_sample',original)
        with data_transfer.inspect(archive,'Lab-export-password-2026',self.cfg.temp_dir) as (manifest,checked):
            self.assertFalse(manifest['archives_included']);self.assertTrue(manifest['separate_archives'])
            import sqlite3
            conn=sqlite3.connect(checked/'databases/projects.sqlite')
            self.assertEqual(conn.execute('SELECT count(*) FROM sessions').fetchone()[0],0)
            self.assertEqual(conn.execute('SELECT count(*) FROM job_schedules').fetchone()[0],1);conn.close()
        for password,raw in [('Wrong-password-2026',original),('Lab-export-password-2026',original[:-1]+bytes([original[-1]^1]))]:
            archive.write_bytes(raw)
            with self.assertRaises(BackupError):
                with data_transfer.inspect(archive,password,self.cfg.temp_dir):pass

    def test_import_into_clean_lab_preserves_history_users_and_schedules(self):
        from app import data_transfer
        from dataclasses import replace
        import sqlite3
        sid,path=self.target();point=self.create()
        jobs.schedule(self.pid,1,'snapshot','full',86400,True)
        export=data_transfer.export(sid,'Lab-export-password-2026')
        archive=path/'ProjectTimeMachine'/export['path']
        prefix=self.root/'clean';prefix.mkdir()
        cfg=replace(projects.base_settings,data_dir=prefix/'state',config_dir=prefix/'config',temp_dir=prefix/'tmp',migrations_dir=prefix/'migration-backups',backups_dir=prefix/'backups',reports_dir=prefix/'reports',content_dir=prefix/'content',metadata_dir=prefix/'metadata')
        with self.assertRaises(BackupError):
            data_transfer.import_metadata(archive,'Wrong-password-2026',cfg,{str(self.pid):str(self.source)},{},'IMPORT')
        self.assertFalse((cfg.data_dir/'projects.sqlite').exists())
        with self.assertRaisesRegex(BackupError,'storage_path'):
            data_transfer.import_metadata(archive,'Lab-export-password-2026',cfg,{str(self.pid):str(self.source)},{str(sid):str(self.source)},'IMPORT')
        self.assertFalse((cfg.data_dir/'projects.sqlite').exists())
        result=data_transfer.import_metadata(archive,'Lab-export-password-2026',cfg,{str(self.pid):str(self.source)},{},'IMPORT')
        self.assertEqual(result['projects'],1)
        conn=sqlite3.connect(cfg.data_dir/'projects.sqlite')
        self.assertEqual(conn.execute('SELECT username FROM users').fetchone()[0],'owner')
        self.assertEqual(conn.execute('SELECT task FROM job_schedules').fetchone()[0],'snapshot');conn.close()
        conn=sqlite3.connect(cfg.data_dir/'projects'/str(self.pid)/'history.sqlite')
        self.assertEqual(conn.execute('SELECT count(*) FROM snapshots').fetchone()[0],2)
        self.assertEqual(conn.execute('SELECT id FROM backup_points').fetchone()[0],point['point_id']);conn.close()
        self.assertTrue(Path(result['backup']).is_dir())


class ExternalRestoreTests(RestoreFixture):
    def test_external_point_restores_to_separate_directory(self):
        path=self.root/'external';path.mkdir();storage.add_root(str(path));sid=storage.register('External',str(path))
        self.cfg=projects.project_settings(projects.get_project(self.pid));projects.current_settings.set(self.cfg)
        full=self.create(storage_id=sid)
        destination=self.root/'sources'/'restored'
        shown=self.preview(full['point_id'],'alternate',destination)
        row=self.apply_preview(shown)
        self.assertEqual(row['state'],'succeeded',row)
        self.assertEqual((destination/'code.py').read_bytes(),(self.source/'code.py').read_bytes())


class BrokerTests(unittest.TestCase):
    def test_usb_discovery_excludes_system_disk_and_keeps_stable_uuid(self):
        from app.usb_devices import partitions
        from types import SimpleNamespace
        data=dict(blockdevices=[dict(type='disk',tran='usb',children=[dict(type='part',uuid='root-uuid',mountpoints=['/'])]),dict(type='disk',tran='usb',children=[dict(type='part',uuid='disk-uuid',label='Lab USB',fstype='exfat',mountpoints=[None],size=1000,ro=False,path='/dev/sdz1')])])
        import json
        with patch('app.usb_devices.subprocess.run',return_value=SimpleNamespace(stdout=json.dumps(data))):
            rows=partitions()
        self.assertEqual([row['uuid'] for row in rows],['disk-uuid'])

    def test_share_validation_and_no_shell_or_password_arguments(self):
        from app.mount_broker import checked_share,checked_text,Broker
        import tempfile
        for value in ('//nas/share,vers=1','//nas/share/../root','-o','//nas/share\npassword=bad'):
            with self.assertRaises(ValueError):checked_share(value)
        with self.assertRaises(ValueError):checked_text('password\nusername=evil')
        with tempfile.TemporaryDirectory() as work:
            root=Path(work);state=root/'state';state.mkdir();base=root/'mounts';base.mkdir()
            broker=Broker(os.geteuid(),os.getegid(),state,base)
            secret='synthetic-password-not-public-credential'
            calls=[]
            with patch('app.mount_broker.run',side_effect=lambda args:calls.append(args)),patch.object(broker,'mounted',side_effect=[None,None,('cifs','//nas/backups')]):
                broker.configure('a'*32,dict(source='//nas/backups',username='owner',password=secret))
            self.assertNotIn(secret,str(calls));self.assertNotIn('shell',str(calls))
            credentials=state/('a'*32+'.credentials')
            self.assertEqual(credentials.stat().st_mode&0o777,0o600)
            self.assertIn(secret,credentials.read_text())
