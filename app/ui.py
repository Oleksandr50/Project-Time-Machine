"""Shared Jinja environment: translation, safe URLs and small display primitives."""
from datetime import datetime,timezone
from urllib.parse import urlencode,urlsplit,parse_qsl
from pathlib import Path
from jinja2 import pass_context
from fastapi.templating import Jinja2Templates
from . import i18n
from .redaction import redact

NAV=[('/', 'dashboard','◫'),('/projects','projects','▦'),('/backups','backups','▤'),
     ('/restore','restore','↶'),('/settings/storages','storages','▱'),
     ('/snapshots','history','◷'),('/functions','diagnostics','⌘'),('/settings','settings','⚙')]
HISTORY=('/snapshots','/timeline','/compare','/compare/text','/files','/file')
DIAGNOSTICS=('/functions','/audit','/audit/export','/logs','/logs/view','/sqlite','/report')
TABS={'history':[('/snapshots','nav.snapshots'),('/timeline','nav.timeline'),('/compare','nav.compare'),('/files','nav.files')],
      'diagnostics':[('/functions','nav.analysis'),('/audit','nav.audit'),('/logs','nav.logs'),('/sqlite','ux.databases')],
      'backups':[('/backups?section=copies','ux.copies'),('/backups?section=create','backup.create'),('/backups?section=jobs','ux.jobs'),('/backups?section=schedule','engine.schedules'),('/backups?section=policy','engine.storage_policy')]}


def section_for(path):
    if path.startswith(('/settings/transfers','/settings/storages/import')):return 'settings'
    if path.startswith('/settings/storages'):return 'storages'
    if path.startswith('/restore'):return 'restore'
    if path in HISTORY:return 'history'
    if path in DIAGNOSTICS:return 'diagnostics'
    if path.startswith('/projects'):return 'projects'
    return {'/':'dashboard','/backups':'backups'}.get(path,'settings')


def display_date(value):
    if not value:return '—'
    try:return datetime.fromisoformat(str(value).replace('Z','+00:00')).strftime('%Y-%m-%d %H:%M:%S UTC')
    except ValueError:return str(value)

PROJECT_ROUTES={p for p,_,_ in NAV if p not in ('/','/projects','/settings','/settings/storages')}|set(HISTORY)|set(DIAGNOSTICS)|{'/file','/compare/text','/logs/view','/sqlite','/report','/api/status','/api/jobs','/restore/preview','/restore/browse','/audit/export'}
QUERY_KEYS={'project_id','snapshot_id','page','per_page','q','sort','order','prefix','kind','severity','risk','a','b','path','status','type','columns','section','jobs_page','preview_id','history_page','source','baseline','new_only','category','review','parent','entity','scope','n','log_q','level','table','records_page','records_per_page','audit_change','view','edit','folder','mode','include_safety'}


def clean_query(request):return {k:v for k,v in request.query_params.items() if k in QUERY_KEYS}


def safe_return(value):
    parsed=urlsplit(value)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith('/') or parsed.path.startswith('//') or '\\' in value or any(ord(c)<32 for c in value):return '/'
    if parsed.path not in PROJECT_ROUTES|{'/','/projects','/account','/admin/users','/settings','/settings/storages','/settings/transfers'}:return '/'
    values={k:v for k,v in parse_qsl(parsed.query) if k in QUERY_KEYS}
    return parsed.path+('?' + urlencode(values) if values else '')


def return_url(request):
    params=clean_query(request)
    return request.url.path+('?' + urlencode(params) if params else '')


@pass_context
def translate(ctx,key,**values):return i18n.tr(key,getattr(ctx['request'].state,'language','ru'),**values)


@pass_context
def url(ctx,endpoint,**params):
    req=ctx['request'];project=getattr(req.state,'project',None)
    if project and (endpoint in PROJECT_ROUTES or endpoint.startswith(('/actions/','/projects/','/backups/','/restore/','/audit/'))):params.setdefault('project_id',project['id'])
    return endpoint+('?' + urlencode({k:v for k,v in params.items() if v is not None and v!=''}) if params else '')


@pass_context
def page_url(ctx,**changes):
    req=ctx['request'];params=clean_query(req);params.update(changes)
    return url(ctx,req.url.path,**params)


def compact(value,limit=55):
    value=str(value or '')
    return value if len(value)<=limit else value[:max(8,limit//3)]+'…'+value[-max(8,limit-limit//3-1):]


def bytes_label(value):
    value=float(value or 0)
    for unit in ('B','KiB','MiB','GiB','TiB'):
        if value<1024:return f'{value:.1f} {unit}' if unit!='B' else f'{int(value)} B'
        value/=1024
    return f'{value:.1f} PiB'


def event_label(value):
    suffix=''
    for ending in ('_started','_failed'):
        if value.endswith(ending):value=value[:-len(ending)];suffix=' · '+i18n.tr('outcome.'+ending[1:]);break
    return i18n.tr('event.'+value)+suffix


def details_label(value):
    import json
    try:data=json.loads(value)
    except (ValueError,TypeError):return ''
    labels=[]
    for key,item in data.items():
        label=i18n.tr('auth.allowed' if key=='allowed' else 'auth.'+key)
        if isinstance(item,bool):item=i18n.tr('common.yes' if item else 'common.no')
        elif key.endswith('_role'):item=i18n.tr('role.'+str(item))
        labels.append(label+': '+str(item))
    return ' · '.join(labels)


def context(request):
    user=getattr(request.state,'user',None)
    locale=getattr(request.state,'language','ru')
    prefs=user or {}
    theme=prefs.get('theme') or request.cookies.get('ptm_theme','system')
    if theme not in ('system','dark','light'):theme='system'
    active=section_for(request.url.path)
    scoped=request.url.path in PROJECT_ROUTES or request.url.path=='/' and 'project_id' in request.query_params
    switch_path={'/restore/preview':'/restore','/compare/text':'/compare','/file':'/files','/logs/view':'/logs'}.get(request.url.path,request.url.path)
    from .version import VERSION
    return {'nav':[item for item in NAV if item[1]!='storages' or user and user['role']=='administrator'],
            'active_section':active,'section_tabs':TABS.get(active,[]),'project_scoped':scoped,'switch_path':switch_path,
            'app_version':VERSION,'locale':locale,'language_options':[(c,d['language_name']) for c,d in i18n.CATALOGS.items()],
            'theme':theme,'scale':prefs.get('scale',100),'return_to':return_url(request)}



def environment():
    templates=Jinja2Templates(directory=str(Path(__file__).resolve().with_name('templates')),context_processors=[context])
    templates.env.globals.update(t=translate,url=url,page_url=page_url)
    templates.env.filters.update(redact=redact,compact=compact,bytes=bytes_label,localize=i18n.message,event=event_label,details=details_label)
    templates.env.filters['display_date']=display_date
    templates.env.filters['utc']=lambda v:datetime.fromtimestamp(v,timezone.utc).isoformat(timespec='seconds') if v is not None else '—'
    return templates


templates=environment()


def render(request,name,**context):return templates.TemplateResponse(request=request,name=name,context={'request':request,'form_values':{},'form_error':None,**context})
