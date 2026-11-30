"""UX contracts exercised with isolated state, real routes and recovery points."""
import re
import unittest
from unittest.mock import patch
from test_stage5 import RestoreFixture
from test_stage2 import PASSWORD,USER_PASSWORD
from app import projects,db,jobs,storage_targets as storage,i18n
from app.backup_storage import BackupError


class Ux078Tests(RestoreFixture):
    def get(self,path):
        response=self.admin.get(path)
        self.assertEqual(response.status_code,200,response.text[:300])
        return response.text

    def test_dashboard_backup_entry_opens_explicit_form_without_queue_write(self):
        before=jobs.job_rows(self.pid)
        text=self.get('/?project_id='+str(self.pid))
        self.assertNotIn('<form method="post" action="/actions/backup',text)
        self.assertIn('section=create',text)
        self.get(f'/backups?project_id={self.pid}&section=create')
        self.assertEqual(jobs.job_rows(self.pid),before)

    def test_queued_confirmation_identifies_actual_project_and_storage(self):
        target=self.root/'archive-disk';target.mkdir();storage.add_root(str(target))
        sid=storage.register('Chosen disk',str(target))
        response=self.post(self.admin,f'/actions/backup?project_id={self.pid}',dict(storage_id=sid,kind='checkpoint'))
        self.assertEqual(response.status_code,303,response.text)
        text=self.get(response.headers['location'])
        self.assertIn('Chosen disk',text)
        row=jobs.job_rows(self.pid)[0]
        self.assertEqual((row['storage_id'],row['kind']),(sid,'checkpoint'))

    def test_global_context_and_project_scope_and_section_switch(self):
        second,_=self.project('another')
        text=self.get('/')
        self.assertNotIn('id="project-switch"',text)
        self.assertIn('another',text)
        text=self.get(f'/?project_id={self.pid}')
        self.assertNotIn(f'href="/?project_id={second}"',text)
        for route,parent in [('/backups','/backups'),('/timeline','/timeline'),('/files','/files'),('/audit','/audit')]:
            text=self.get(route+f'?project_id={self.pid}')
            self.assertIn('action="'+parent+'" method="get" class="project-switcher"',text)
        for route in ['/projects','/settings/storages','/settings/transfers']:
            self.assertNotIn('id="project-switch"',self.get(route))

    def test_project_forms_are_separate_and_errors_preserve_safe_values(self):
        self.assertNotIn('action="/projects/add"',self.get('/projects'))
        self.assertIn('action="/projects/add"',self.get('/projects?view=new'))
        response=self.post(self.admin,'/projects/add',dict(name='Keep name',description='Keep description',category='python',path=str(self.root/'sources/missing')))
        self.assertEqual(response.status_code,400,response.text)
        self.assertIn('value="Keep name"',response.text)
        self.assertIn('Keep description',response.text)
        self.assertIn('role="alert"',response.text)
        self.assertIn('action="/projects/add"',response.text)

    def test_folder_registration_probes_and_edit_retry_reuses_record(self):
        target=self.root/'archive-disk';target.mkdir();storage.add_root(str(target))
        data=dict(name='New storage',path=str(target),current_password=PASSWORD)
        with patch.object(storage,'probe',side_effect=BackupError('storage_readonly')):
            response=self.post(self.admin,'/settings/storages/add',data)
        self.assertEqual(response.status_code,400,response.text)
        sid=storage.rows()[0]['id']
        self.assertIn(f'name="storage_id" value="{sid}"',response.text)
        response=self.post(self.admin,'/settings/storages/add',dict(data,storage_id=sid))
        self.assertEqual(response.status_code,303,response.text)
        self.assertEqual(len(storage.rows()),1)
        self.assertTrue((target/'ProjectTimeMachine').is_dir())
        self.assertIn('ux.storage_saved',response.headers['location'])
        self.get('/settings/storages')

    def test_browsers_enforce_roots_and_missing_storage_root_has_guidance(self):
        text=self.get('/settings/storages/browse')
        self.assertIn('role="alert"',text)
        self.assertNotIn('href="/settings/storages/browse"',text)
        outside=self.root/'outside';outside.mkdir()
        self.assertIn(self.admin.get('/projects/browse',params={'path':str(outside)}).status_code,(400,403))
        (self.root/'sources/link').symlink_to(outside,target_is_directory=True)
        text=self.get('/projects/browse')
        self.assertNotIn('sources/link',text)
        self.assertIn(self.admin.get('/projects/browse',params={'path':str(self.root/'sources/link')}).status_code,(400,403))

    def test_single_archive_catalog_links_restore_and_deduplicates_snapshots(self):
        full=self.create()
        text=self.get(f'/backups?project_id={self.pid}')
        self.assertIn('source=point%3A'+full['point_id'],text)
        # Details are rendered for real rows, preserving verify/protect controls.
        self.assertIn('name="point_id" value="'+full['point_id']+'"',text)
        text=self.get(f'/restore?project_id={self.pid}')
        self.assertEqual(text.count('value="point:'+full['point_id']+'"'),1)
        self.assertNotIn('value="snapshot:'+str(full['snapshot_id'])+'"',text)
        self.assertIn('<option value="" disabled selected>',text)
        linked=self.get(f'/restore?project_id={self.pid}&source=snapshot:{full["snapshot_id"]}')
        self.assertIn('value="point:'+full['point_id']+'" selected',linked)

    def test_restore_inline_errors_preserve_source_and_confirmation_remains_required(self):
        full=self.create()
        response=self.post(self.admin,f'/restore/preview?project_id={self.pid}',dict(source='point:'+full['point_id'],mode='alternate',destination=''))
        self.assertEqual(response.status_code,400,response.text)
        self.assertIn('value="alternate" selected',response.text)
        self.assertIn('value="point:'+full['point_id']+'" selected',response.text)
        self.assertIn('role="alert"',response.text)
        target=self.root/'sources/restored';shown=self.preview(full['point_id'],'alternate',target)
        text=self.get(f'/restore/preview?project_id={self.pid}&preview_id={shown["id"]}')
        self.assertIn('name="confirmation" pattern="RESTORE"',text)
        self.assertFalse(target.exists())
        response=self.post(self.admin,f'/restore/confirm?project_id={self.pid}',dict(preview_id=shown['id'],confirmation_token=shown['token']))
        self.assertEqual(response.status_code,400)
        self.assertFalse(target.exists())

    def test_new_pages_and_group_navigation_translate_in_four_languages(self):
        for locale in ('en','ru','pl','uk'):
            self.post(self.admin,'/account/preferences',dict(locale=locale,theme='light',scale=100))
            for route,parent in [('/settings/storages?mode=new&kind=folder','storages'),('/settings/transfers','settings'),('/timeline','history'),('/sqlite','diagnostics')]:
                text=self.get(route)
                self.assertIn('class="nav-item active"',text)
                self.assertIn(i18n.tr('nav.'+parent,locale),text)
                self.assertNotRegex(text,r'>(?:ux|engine\.storage_)[a-z_.]+<')
            self.assertNotIn('stage 5',i18n.CATALOGS[locale]['engine.chain_hint'].lower())

    def test_transfer_pages_and_project_browser_require_administrator(self):
        uid=self.create_user('reader','viewer');self.grant(uid,self.pid)
        viewer=self.client();self.signin(viewer,'reader',USER_PASSWORD)
        for route in ['/settings/transfers','/settings/storages','/projects/browse',f'/restore/browse?project_id={self.pid}']:
            self.assertEqual(viewer.get(route).status_code,403)
        text=viewer.get('/projects').text
        self.assertNotIn('href="/projects?edit=',text)
        self.assertNotIn('action="/projects/add"',text)

    def test_usb_edit_is_bound_to_its_uuid_and_cannot_switch_storage_type(self):
        row=dict(id=9,kind='usb',name='Saved USB',path='/unavailable',volume_uuid='SAVED-UUID',subpath='',enabled=0,broker_key='')
        devices=[dict(uuid=uuid,label=uuid,size=1000,fstype='ext4',ro=False) for uuid in ('OTHER-UUID','SAVED-UUID')]
        with patch.object(storage,'rows',return_value=[row]),patch.object(storage,'get',return_value=row),patch('app.usb_devices.partitions',return_value=devices):
            text=self.get('/settings/storages?edit=9')
        self.assertIn('value="SAVED-UUID" selected',text)
        self.assertNotIn('value="OTHER-UUID"',text)
        self.assertNotIn('href="/settings/storages?mode=new&amp;kind=smb"',text)


if __name__=='__main__':unittest.main()
