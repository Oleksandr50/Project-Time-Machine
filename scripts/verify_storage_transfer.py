"""Disposable native HTTP export/import/restart acceptance test; no real mounts."""
from pathlib import Path
from http.cookiejar import CookieJar
from urllib.request import build_opener,HTTPCookieProcessor,ProxyHandler,Request
from urllib.parse import urlencode
import argparse,json,re,secrets,socket,sqlite3,subprocess,sys,tempfile,time


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--wheelhouse');arguments=parser.parse_args()
    source=Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix='ptm-storage-http-') as temporary:
        root=Path(temporary);prefix=root/'installation';dest=root/'destination';dest.mkdir()
        project=root/'projects'/'one';project.mkdir(parents=True);(project/'sample.txt').write_text('Lab only')
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        base='http://127.0.0.1:'+str(port)
        jar=CookieJar();client=build_opener(ProxyHandler({}),HTTPCookieProcessor(jar))
        password=secrets.token_urlsafe(24);export_password=secrets.token_urlsafe(24)
        def call(path,data=None):
            headers={'Origin':base,'Accept-Language':'en'}
            if data is not None:
                csrf=next((cookie.value for cookie in jar if cookie.name=='ptm_csrf'),'')
                data=urlencode(dict(csrf_token=csrf,**data)).encode()
            with client.open(Request(base+path,data=data,headers=headers),timeout=60) as response:return response.read().decode()
        def manage(*arguments):
            subprocess.run([sys.executable,'-B',str(source/'scripts/manage.py'),'--prefix',str(prefix),*arguments],check=True,stdout=subprocess.DEVNULL,timeout=90)
        try:
            install=[sys.executable,'-B',str(source/'scripts/install.py'),'--prefix',str(prefix),'--port',str(port)]
            if arguments.wheelhouse:install+=['--wheelhouse',str(Path(arguments.wheelhouse).resolve())]
            subprocess.run(install,check=True,stdout=subprocess.DEVNULL,timeout=180)
            call('/setup');call('/setup',dict(username='lab-owner',password=password,confirm_password=password,language='en'))
            manage('allow-root',str(project.parent))
            call('/projects/add',dict(path=str(project),name='Lab project'))
            call('/actions/analyze?project_id=1',dict(description='Lab snapshot'))
            call('/settings/storages/root',dict(path=str(dest),current_password=password))
            call('/settings/storages/add',dict(name='Lab destination',path=str(dest),current_password=password))
            call('/backups/schedule?project_id=1',dict(task='snapshot',kind='full',enabled='on',current_password=password))
            result=call('/settings/storages/export',dict(storage_id=1,export_password=export_password,current_password=password))
            relative=re.search(r'exports/[0-9a-f]{32}\.ptmx',result)[0]
            preview=call('/settings/storages/import-preview',dict(storage_id=1,relative_path=relative,export_password=export_password,current_password=password))
            plan_id=re.search(r'name="plan_id" value="([0-9a-f]{32})"',preview)[1]
            call('/settings/storages/import-confirm',dict(plan_id=plan_id,project_1=str(project),storage_1=str(dest),confirmation='IMPORT',export_password=export_password,current_password=password))
            result_file=prefix/'tmp/import-plans'/(plan_id+'.result')
            for _ in range(120):
                if result_file.exists():break
                time.sleep(.5)
            assert result_file.exists(),'Import worker did not report completion'
            assert json.loads(result_file.read_text()).get('ok'),result_file.read_text()
            for _ in range(60):
                try:call('/healthz');break
                except Exception:time.sleep(.5)
            jar.clear();call('/login');call('/login',dict(username='lab-owner',password=password,language='en'))
            assert 'Lab project' in call('/projects')
            with sqlite3.connect(prefix/'state/projects.sqlite') as conn:
                assert conn.execute('SELECT count(*) FROM projects').fetchone()[0]==1
                assert conn.execute('SELECT count(*) FROM job_schedules').fetchone()[0]==1
            assert (project/'sample.txt').read_text()=='Lab only'
            print(json.dumps(dict(status='passed',checks=['HTTP storage registration','encrypted export','import path preview','confirmed import with managed restart','administrator sign-in after import','project and schedule preserved','source unchanged'])))
        finally:
            if (prefix/'installation.json').exists():manage('stop')


if __name__=='__main__':main()
