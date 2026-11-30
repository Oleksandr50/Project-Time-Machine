"""Administrator-only storage registry controls; no arbitrary mount commands."""
from fastapi import APIRouter,Request,Form
from fastapi.responses import RedirectResponse
from . import auth,projects,storage_targets as storage
from .ui import render
from .backup_storage import BackupError

router=APIRouter()


def administrator(request):
    if request.state.user['role']!='administrator':raise auth.AuthError(403,'Требуется роль Administrator')


def storage_page(request,form_values=None,error=None,status_code=200):
    administrator(request)
    from pathlib import Path
    from .filesystem import open_directory
    import os,shutil
    items=[]
    for row in storage.rows():
        item=dict(row,status='storage_unavailable',free=None)
        if not row['enabled']:item['status']='storage_disabled'
        else:
            try:
                with storage._pinned(row) as (path,_):
                    item.update(status='storage_available',free=shutil.disk_usage(path).free)
            except BackupError as exc:
                item['status']=exc.code
                if row['kind']=='folder':
                    try:
                        with open_directory(row['path']) as fd:
                            os.stat('ProjectTimeMachine',dir_fd=fd,follow_symlinks=False)
                    except FileNotFoundError:
                        if Path(row['path']).is_dir():item['status']='storage_unchecked'
                    except OSError:pass
        items.append(item)
    values=form_values or {}
    editing=None
    edit_id=values.get('storage_id') or request.query_params.get('edit')
    if edit_id:
        editing=storage.get(int(edit_id))
    mode=request.query_params.get('mode')
    kind=editing['kind'] if editing else values.get('kind') or request.query_params.get('kind','folder' if values or error else '')
    if kind not in ('','folder','smb','usb'):raise BackupError('policy')
    from .usb_devices import partitions
    response=render(request,'storages.html',title_key='storage.title',storages=items,roots=storage.roots(),
                    notice=request.query_params.get('notice',''),usb_devices=partitions(),chosen_folder=request.query_params.get('folder',''),
                    editing_storage=editing,storage_kind=kind,show_storage_form=mode=='new' or editing is not None or bool(error),
                    form_values=values,form_error=error)
    response.status_code=status_code
    return response


@router.get('/settings/storages')
def page(request:Request):
    return storage_page(request)


@router.get('/settings/transfers')
def transfers(request:Request):
    administrator(request)
    section=request.query_params.get('section','export')
    if section not in ('export','import'):raise BackupError('policy')
    return render(request,'transfers.html',title_key='ux.transfer',storages=storage.rows(),transfer_section=section)


@router.get('/settings/storages/browse')
def browse(request:Request,path:str=''):
    from pathlib import Path
    import os,stat
    from .filesystem import absolute,open_directory,inside,forbidden
    administrator(request);allowed=storage.roots()
    directory=absolute(path) if path else allowed[0] if allowed else None
    if directory is None:return storage_page(request,error='ux.storage_root_first')
    if not any(inside(directory,root) for root in allowed) or forbidden(directory):raise BackupError('storage_path')
    folders=[]
    with open_directory(directory) as fd:
        with os.scandir(fd) as entries:
            for entry in entries:
                if len(folders)>=1000:break
                candidate=directory/entry.name
                if not forbidden(candidate) and stat.S_ISDIR(entry.stat(follow_symlinks=False).st_mode):folders.append(str(candidate))
    from urllib.parse import urlencode
    return render(request,'storage_browse.html',title_key='storage.folder',path=str(directory),folders=sorted(folders),roots=allowed,browse_route='/settings/storages/browse',return_url='/settings/storages?mode=new&kind=folder',choose_url='/settings/storages?'+urlencode(dict(mode='new',kind='folder',folder=str(directory))))


@router.post('/settings/storages/root')
def root(request:Request,path:str=Form(...),current_password:str=Form(...)):
    administrator(request)
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)) as (conn,user):
        storage.add_root(path,conn)
        auth.event(conn,user['user_id'],'storage_root_added',auth.peer(request),'success')
    return RedirectResponse('/settings/storages?mode=new&kind=folder&notice=ux.root_saved',303)


@router.post('/settings/storages/add')
def add(request:Request,name:str=Form(...),path:str=Form(...),current_password:str=Form(...),storage_id:str=Form(default='')):
    administrator(request)
    saved_id=None
    try:
        with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)) as (conn,user):
            saved_id=storage.register(name,path,conn=conn,replace_id=int(storage_id) if storage_id else None)
            auth.event(conn,user['user_id'],'storage_added',auth.peer(request),'success')
        storage.probe(saved_id)
    except (BackupError,OSError,ValueError) as exc:
        return storage_page(request,form_values=dict(name=name,path=path,storage_id=saved_id or storage_id),
                            error='engine.'+exc.code if isinstance(exc,BackupError) else 'ux.path_invalid',status_code=400)
    return RedirectResponse('/settings/storages?notice=ux.storage_saved',303)


@router.post('/settings/storages/probe')
def probe(request:Request,storage_id:int=Form(...)):
    administrator(request);storage.probe(storage_id)
    return RedirectResponse('/settings/storages?notice=storage.probe_ok',303)


@router.post('/settings/storages/update')
def update(request:Request,storage_id:int=Form(...),name:str=Form(...),enabled:str=Form(default='off'),current_password:str=Form(...)):
    administrator(request)
    if not name.strip() or len(name)>200:raise BackupError('policy')
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)) as (conn,user):
        if conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued','running') AND (storage_id=? OR task IN ('restore','restore_undo'))",(storage_id,)).fetchone():raise BackupError('busy')
        conn.execute('UPDATE storage_targets SET name=?,enabled=? WHERE id=?',(name.strip(),int(enabled=='on'),storage_id))
        auth.event(conn,user['user_id'],'storage_updated',auth.peer(request),'success')
    return RedirectResponse('/settings/storages',303)


@router.post('/settings/storages/smb')
def smb(request:Request,name:str=Form(...),source:str=Form(...),username:str=Form(...),password:str=Form(...),domain:str=Form(default=''),subpath:str=Form(default=''),current_password:str=Form(...),storage_id:str=Form(default='')):
    administrator(request)
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)):pass
    try:
        storage.connect_smb(name,source,username,password,domain,subpath,int(storage_id) if storage_id else None)
    except BackupError as exc:
        return storage_page(request,form_values=dict(name=name,source=source,username=username,domain=domain,
                            subpath=subpath,kind='smb',storage_id=storage_id),error='engine.'+exc.code,status_code=400)
    return RedirectResponse('/settings/storages?notice=ux.storage_saved',303)


@router.post('/settings/storages/usb')
def usb(request:Request,name:str=Form(...),volume_uuid:str=Form(...),subpath:str=Form(default=''),current_password:str=Form(...)):
    administrator(request)
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)):pass
    storage.connect_usb(name,volume_uuid,subpath)
    return RedirectResponse('/settings/storages',303)


@router.post('/settings/storages/connect')
def connect(request:Request,storage_id:int=Form(...)):
    administrator(request)
    row=storage.get(storage_id)
    if row['broker_key']:
        from .mount_client import request as command
        with command('connect',row['broker_key']):pass
    with projects.registry() as conn:
        conn.execute('UPDATE storage_targets SET enabled=1 WHERE id=?',(storage_id,))
        auth.event(conn,request.state.user['user_id'],'storage_connected',auth.peer(request),details={'storage_id':storage_id})
    storage.probe(storage_id)
    return RedirectResponse('/settings/storages?notice=storage.probe_ok',303)


@router.post('/settings/storages/disconnect')
def disconnect(request:Request,storage_id:int=Form(...),current_password:str=Form(...)):
    administrator(request)
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)) as (conn,user):
        if conn.execute("SELECT 1 FROM jobs WHERE state IN ('queued','running') AND (storage_id=? OR task IN ('restore','restore_undo'))",(storage_id,)).fetchone():raise BackupError('busy')
        row=storage.get(storage_id)
        from pathlib import Path
        from .filesystem import inside
        cfg=projects.base_settings
        if any(inside(Path(value),Path(row['path'])) for value in (cfg.app_root,cfg.config_dir,cfg.data_dir,cfg.content_dir,cfg.temp_dir,cfg.logs_dir)):
            raise BackupError('storage_identity')
        if row['broker_key']:
            from .mount_client import request as command
            with command('disconnect',row['broker_key']):pass
        else:raise BackupError('storage_broker')
        auth.event(conn,user['user_id'],'storage_disconnected',auth.peer(request),'success')
    return RedirectResponse('/settings/storages',303)


@router.post('/settings/storages/export')
def export(request:Request,storage_id:int=Form(...),export_password:str=Form(...),current_password:str=Form(...)):
    administrator(request)
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)):pass
    from .data_transfer import export as create_export
    result=create_export(storage_id,export_password)
    return render(request,'transfer_result.html',title_key='storage.export',result=result)


@router.post('/settings/storages/import-preview')
def import_preview(request:Request,storage_id:int=Form(...),relative_path:str=Form(...),export_password:str=Form(...),current_password:str=Form(...)):
    import re,uuid,time
    from .backup_storage import private_dir,digest_file
    from .maintenance import atomic_json
    from .data_transfer import inspect
    administrator(request)
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)):pass
    if not re.fullmatch(r'exports/[0-9a-f]{32}\.ptmx',relative_path):raise BackupError('unsafe_path')
    with storage.pinned(storage_id) as (root,_):
        path=root/relative_path
        with inspect(path,export_password,projects.base_settings.temp_dir) as (manifest,_):
            plan_id=uuid.uuid4().hex
            plan=dict(storage_id=storage_id,relative_path=relative_path,manifest=manifest,sha256=digest_file(path),
                      session_digest=request.state.auth['digest'],expires=time.time()+900,launched=False)
            atomic_json(private_dir(projects.base_settings.temp_dir/'import-plans')/plan_id,plan)
    return render(request,'transfer_import.html',title_key='storage.import',plan=plan,plan_id=plan_id)


@router.post('/settings/storages/import-confirm')
def import_confirm(request:Request,plan_id:str=Form(...),export_password:str=Form(...),current_password:str=Form(...),confirmation:str=Form(...)):
    import re,json,time,subprocess,sys
    from .backup_storage import read_private,digest_file
    from .maintenance import atomic_json
    from .data_transfer import inspect
    from .migrations import migration_lock
    administrator(request)
    if confirmation!='IMPORT' or not re.fullmatch('[0-9a-f]{32}',plan_id):raise BackupError('confirm')
    cfg=projects.base_settings;prefix=cfg.config_dir.parent
    if prefix/'state'!=cfg.data_dir or not (prefix/'installation.json').exists():raise BackupError('transfer_installation')
    with auth.admin_transaction(request.state.auth['digest'],current_password,auth.peer(request)):pass
    path=cfg.temp_dir/'import-plans'/plan_id
    with migration_lock(path.with_suffix('.lock')):
        with read_private(path) as stream:plan=json.load(stream)
        if plan['session_digest']!=request.state.auth['digest'] or plan['expires']<time.time() or plan['launched']:raise BackupError('confirm')
        with storage.pinned(plan['storage_id']) as (root,_):
            archive=root/plan['relative_path']
            if digest_file(archive)!=plan['sha256']:raise BackupError('corrupt')
            with inspect(archive,export_password,cfg.temp_dir):pass
        from .filesystem import validate_project,absolute,open_directory
        project_paths={str(project['id']):str(validate_project(request.state.form.get('project_'+str(project['id']),''),cfg)) for project in plan['manifest']['projects']}
        storage_paths={}
        for item in plan['manifest']['storages']:
            value=request.state.form.get('storage_'+str(item['id']),'')
            if value:
                with open_directory(absolute(value)):pass
                storage_paths[str(item['id'])]=value
        plan.update(project_paths=project_paths,storage_paths=storage_paths,launched=True);atomic_json(path,plan)
        from . import installation
        arguments=[sys.executable,'-B','-m','app.transfer_worker',plan_id]
        if installation.service_owned(prefix) and installation.service_active(prefix):
            arguments=['systemd-run','--user','--scope','--quiet','--unit=ptm-import-'+plan_id,*arguments]
        process=subprocess.Popen(arguments,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                                 cwd=cfg.app_root,env=__import__('os').environ.copy(),start_new_session=True)
        process.stdin.write(export_password.encode('utf-8'));process.stdin.close()
    return render(request,'transfer_pending.html',title_key='storage.import',plan_id=plan_id)


@router.get('/settings/storages/import-status')
def import_status(request:Request,plan_id:str):
    import re,json
    from .backup_storage import read_private
    administrator(request)
    if not re.fullmatch('[0-9a-f]{32}',plan_id):raise BackupError('policy')
    path=projects.base_settings.temp_dir/'import-plans'/(plan_id+'.result')
    result=None
    try:
        with read_private(path) as stream:result=json.load(stream)
    except FileNotFoundError:pass
    return render(request,'transfer_status.html',title_key='storage.import',result=result,plan_id=plan_id)
