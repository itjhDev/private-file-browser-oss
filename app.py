from werkzeug.exceptions import HTTPException
import os, hmac, json, mimetypes, hashlib, tempfile, fcntl, re, stat, secrets
from pathlib import Path
from datetime import datetime
from flask import Flask, request, abort, render_template_string, send_file, url_for, redirect, jsonify, g, session, flash

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=520*1024*1024, MAX_FORM_MEMORY_SIZE=4*1024*1024)
ROOT = Path(os.environ.get('ROOT_DIR', '/work/files')).resolve(strict=True)
KEY = os.environ['ACCESS_KEY']
if len(KEY) < 32:
    raise RuntimeError('ACCESS_KEY too short')
WRITE_KEY = os.environ.get('WRITE_KEY', '')
if WRITE_KEY and (len(WRITE_KEY)<32 or WRITE_KEY==KEY): raise RuntimeError('Invalid WRITE_KEY')
STATE_DIR = Path(os.environ.get('STATE_DIRECTORY', '/var/lib/private-file-browser'))
STATE_DIR.mkdir(parents=True,exist_ok=True)
SETTINGS_FILE = STATE_DIR / 'preview-settings.json'
DEFAULT_EXTENSIONS = [
    'yaml','yml','json','xml','csv','tsv','txt','log','md','markdown','ini','conf','toml',
    'py','js','mjs','cjs','ts','tsx','jsx','sh','bash','zsh','sql','env','properties',
    'go','java','c','h','cpp','hpp','rs','rb','php','css','scss','less','dockerfile','makefile'
]
SUPPORTED_EXTENSIONS = sorted(set(DEFAULT_EXTENSIONS))
DEFAULT_SETTINGS = {'extensions': DEFAULT_EXTENSIONS, 'max_mb': 5, 'highlight': True, 'line_numbers': True, 'theme':'dark','font_size':14,'mode':'auto'}

def load_settings():
    try:
        data = json.loads(SETTINGS_FILE.read_text('utf-8'))
        exts = data.get('extensions', DEFAULT_SETTINGS['extensions'])
        if not isinstance(exts, list): raise ValueError()
        exts = sorted({str(x).lower().lstrip('.') for x in exts if re.fullmatch(r'[a-zA-Z0-9_+-]{1,32}', str(x).lstrip('.'))})
        max_mb = max(1, min(50, int(data.get('max_mb', 5))))
        return {'extensions': exts, 'max_mb': max_mb,
                'theme':'light' if data.get('theme')=='light' else 'dark', 'mode':'download' if data.get('mode')=='download' else 'auto', 'font_size':max(12,min(22,int(data.get('font_size',14)))),
                'highlight': bool(data.get('highlight', True)),
                'line_numbers': bool(data.get('line_numbers', True))}
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return DEFAULT_SETTINGS.copy()

SETTINGS = load_settings()
MODES = {k: os.environ.get(k.upper() + '_MODE', default).lower() for k, default in {
    'html':'inline','pdf':'inline','image':'inline','video':'inline','audio':'inline','text':'inline','default':'download'}.items()}
if any(v not in {'inline','download'} for v in MODES.values()):
    raise RuntimeError('文件类型策略只能设置为 inline 或 download')

from werkzeug.security import check_password_hash
import sqlite3, time, shutil
from datetime import timedelta
app.secret_key = os.environ['SESSION_SECRET']
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict', PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
ADMIN_USER=os.environ.get('ADMIN_USER','admin')
ADMIN_HASH=os.environ['ADMIN_PASSWORD_HASH']

from itsdangerous import URLSafeSerializer, BadSignature

share_signer = URLSafeSerializer(app.secret_key, salt="pfb-share-copy-v1", signer_kwargs={"digest_method": hashlib.sha256})


def share_digest(key):
    if not key.startswith("s."):
        return hashlib.sha256(key.encode()).hexdigest()
    try:
        digest = share_signer.loads(key[2:])
    except BadSignature:
        abort(403)
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        abort(403)
    return digest


def db():
    c=sqlite3.connect(STATE_DIR/'manager.sqlite3',timeout=15)
    c.execute('CREATE TABLE IF NOT EXISTS shares (digest TEXT PRIMARY KEY, path TEXT NOT NULL, expires INTEGER NOT NULL, identity TEXT NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS trash (id TEXT PRIMARY KEY, path TEXT NOT NULL, created INTEGER NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS share_dates (digest TEXT PRIMARY KEY, created INTEGER NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS retention (id TEXT PRIMARY KEY, expires INTEGER NOT NULL)')
    c.commit(); return c

@app.cli.command("expire-trash")
def expire_trash():
    trash = ROOT / '.pfb-trash'
    if trash.is_symlink():
        raise RuntimeError("回收站路径无效")
    with (STATE_DIR/'edit.lock').open('a') as lock, db() as conn:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for ident, in conn.execute("SELECT id FROM retention WHERE expires<=?", (int(time.time()),)).fetchall():
            if not re.fullmatch('[0-9a-f]{40}', ident):
                continue
            item = trash / ident
            if item.is_dir() and not item.is_symlink():
                shutil.rmtree(item)
            else:
                item.unlink(missing_ok=True)
            conn.execute("DELETE FROM trash WHERE id=?", (ident,))
            conn.execute("DELETE FROM retention WHERE id=?", (ident,))


def csrf():
    return session.get('csrf','')
app.jinja_env.globals['csrf']=csrf

@app.before_request
def authenticate():
    global SETTINGS
    SETTINGS=load_settings()
    g.can_write=False; g.key=''; g.shared=False
    if request.endpoint=='login': return
    keys=request.args.getlist('key')
    if keys:
        if len(keys)!=1 or request.method not in ('GET','HEAD'): abort(403)
        k=keys[0]; g.key=k
        if request.endpoint not in ('browse','preview_text'): abort(403)
        if hmac.compare_digest(k.encode(),KEY.encode()) and os.environ.get('LEGACY_ACCESS','false')=='true': return
        with db() as c:
            row=c.execute('SELECT path,expires,identity FROM shares WHERE digest=?',(share_digest(k),)).fetchone()
        if not row or (row[1] != -1 and row[1] <= time.time()): abort(403)
        p=resolve(row[0]); st=p.stat()
        if row[2]!=f"{st.st_dev}:{st.st_ino}": abort(403)
        requested = resolve(request.view_args.get('path', ''))
        if requested != p and not (p.is_dir() and requested.is_relative_to(p)):
            abort(403)
        g.share_root = p
        g.shared=True; return
    if session.get('auth')!=hashlib.sha256(ADMIN_HASH.encode()).hexdigest():
        if request.method=='GET': return redirect(url_for('login'))
        abort(403)
    g.can_write=True
    if request.method=='POST':
        if request.headers.get('Sec-Fetch-Site') in ('cross-site','same-site'): abort(403)
        if not csrf() or not hmac.compare_digest(request.form.get('csrf',''),csrf()): abort(403)
        if request.endpoint!='create_item' and (request.content_length is None or request.content_length>4*1024*1024): abort(413)

@app.after_request
def headers(response):
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'private, no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    if 'Content-Security-Policy' not in response.headers:
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; media-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    if request.endpoint == 'edit_text':
        response.headers['Content-Security-Policy'] += "; frame-src 'self' about:"
    return response

def resolve(path):
    try:
        p = ROOT
        for part in Path(path).parts:
            if part in ('..', '.') or part.startswith('.') or part == '/': abort(404)
            p = p / part
            if p.is_symlink(): abort(404)
        p = p.resolve(strict=True)
        if not p.is_relative_to(ROOT): abort(404)
        return p
    except (OSError, RuntimeError, ValueError):
        abort(404)

def with_key(endpoint, **kwargs):
    return url_for(endpoint, **({'key':g.key} if g.key else {}), **kwargs)

def human_size(n):
    for unit in ['B','KB','MB','GB','TB']:
        if n < 1024 or unit == 'TB': return f'{n:.1f} {unit}'
        n /= 1024

@app.template_global()
def storage_usage():
    disk = shutil.disk_usage(ROOT)
    return human_size(disk.used), human_size(disk.total), round(100 * disk.used / max(disk.total, 1))


app.jinja_env.globals['prefs'] = lambda: SETTINGS

from markupsafe import Markup

ICON_PATHS = {'browse': 'M3 6h6l2 2h10v11H3z', 'shares': 'M8 11l8-5m-8 7 8 5 M7 12a2 2 0 1 1-4 0 2 2 0 1 1 4 0 M20 5a2 2 0 1 1-4 0 2 2 0 1 1 4 0 M20 19a2 2 0 1 1-4 0 2 2 0 1 1 4 0', 'trash_page': 'M3 6h18 M9 6V3h6v3 M6 6l1 15h10l1-15 M10 10v7m4-7v7', 'settings_page': 'M3 6h9m4 0h5M3 12h2m4 0h12M3 18h12m4 0h2 M12 3v6M7 9v6m10 0v6', 'upload': 'M12 16V3m-5 5 5-5 5 5 M4 15v5h16v-5', 'folderadd': 'M3 6h6l2 2h10v11H3z M12 10v6m-3-3h6', 'file': 'M5 3h9l5 5v13H5z M14 3v6h5', 'fileadd': 'M5 3h9l5 5v13H5z M12 11v6m-3-3h6', 'code': 'M8 7l-5 5 5 5m8-10 5 5-5 5m-3-13-3 16', 'rename': 'M4 16 16 4l4 4L8 20l-5 1z M14 6l4 4', 'logout': 'M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5', 'search': 'M16 16l5 5 M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0'}


@app.template_global()
def icon(name):
    return Markup('<svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px"><path d="{}"/></svg>').format(ICON_PATHS[name])


BASE_STYLE = """
:root {
    color-scheme: light;
    --canvas: #f4f7fc;
    --surface: #fff;
    --ink: #142341;
    --muted: #52627c;
    --line: #dce5f2;
    --accent: #155eef;
    --accent-soft: #eaf1ff;
    --danger: #a32939;
}
* {box-sizing:border-box}
body {margin:0;background:var(--canvas);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
dialog{width:min(420px,92vw);border:1px solid var(--line);border-radius:14px;padding:22px;color:var(--ink);white-space:normal;box-shadow:0 12px 44px #13234125}dialog::backdrop{background:#15223a45}dialog form{display:flex;gap:8px;flex-wrap:wrap}dialog h2{font-size:18px}main {min-width:0;max-width:1160px;margin:28px auto;padding:0 24px}
.app-layout {display:grid;grid-template-columns:216px minmax(0,1fr);min-height:100vh}
.app-layout main {width:100%}
.sidebar {background:#f8faff;border-right:1px solid var(--line);padding:26px 16px}
.nav-toggle{display:none}.sidebar-brand {display:flex;align-items:center;gap:10px;font-size:17px;font-weight:750;margin:0 0 24px}
.folder-mark {display:inline-block;width:23px;height:16px;background:#f8bb35;border-radius:4px;position:relative;flex:none}
.folder-mark::before {content:'';position:absolute;left:2px;top:-3px;width:9px;height:5px;border-radius:3px;background:inherit}
.sidebar nav {display:grid;gap:5px}
.sidebar nav a {padding:10px 12px;border-radius:9px;color:var(--muted);font-weight:600}
.sidebar nav a[aria-current] {background:#dfeaff;color:#184ab6}
header {display:flex;justify-content:space-between;align-items:center;gap:16px;padding:8px 0 17px}
header h1 {font-size:clamp(20px,3vw,28px);line-height:1.25;margin:0;overflow-wrap:anywhere}
small,.muted,.hint {color:var(--muted)}
section {background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:20px;margin-top:12px;box-shadow:0 4px 16px #14234108}
a {color:#174ebf;text-decoration:none}
a:hover {text-decoration:underline}
button,.button {display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--line);border-radius:8px;background:#fff;color:var(--ink);padding:8px 12px;font:inherit;font-weight:600;cursor:pointer}
button:hover,.button:hover {background:var(--accent-soft)}
button.primary,.button.primary {background:var(--accent);color:#fff;border-color:var(--accent)}
button.primary:hover {background:#114cc5}
button:disabled {opacity:.55;cursor:wait}
button.danger {color:var(--danger)}
:focus-visible {outline:2px solid var(--accent);outline-offset:3px}
input,select,textarea {max-width:100%;min-width:0;border:1px solid var(--line);border-radius:8px;padding:9px 11px;font:inherit;color:inherit;background:#fff}
table {width:100%;border-collapse:collapse}
td,th {text-align:left;padding:12px 9px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th {color:var(--muted);font-size:12px;background:#f4f7fc}
footer {margin-top:16px;color:var(--muted);font-size:13px}
.pill {background:var(--accent-soft);color:#174ebf;border-radius:20px;padding:6px 10px;font-size:12px}
.toolbar,.field {display:flex;gap:9px;flex-wrap:wrap;align-items:center}
@media(max-width:800px) {
    .app-layout {display:block}
    .sidebar {border-right:0;border-bottom:1px solid var(--line);padding:12px 16px}
    .sidebar-brand {margin-bottom:8px}
    .sidebar nav {display:none}.sidebar:has(.nav-toggle[aria-expanded=true]) nav{display:flex;flex-wrap:wrap}.sidebar .nav-toggle{display:block}.sidebar small,.sidebar progress{display:none}.sidebar-brand{display:inline-flex;margin:0 0 0 10px}.sidebar button.nav-toggle{display:inline-flex}
    .sidebar nav a {padding:6px 9px;font-size:13px}
    main {margin:14px auto;padding:0 12px}
    section {padding:14px 10px}
    td,th {padding:8px 5px}
}
"""

WORKSPACE_START = """
{% if g.can_write %}
<div class="app-layout">
<aside class="sidebar">
    <button type="button" class="nav-toggle" aria-expanded="false" aria-label="导航" onclick="this.setAttribute('aria-expanded',this.getAttribute('aria-expanded')!=='true')">☰</button><a class="sidebar-brand" href="{{ url_for('browse') }}"><span class="folder-mark" aria-hidden="true"></span>私人文件库</a>
    <nav aria-label="工作区">
        {% set active = {'shares':'shares','trash_page':'trash_page','settings_page':'settings_page'}.get(request.endpoint,'browse') %}
        {% for endpoint, label in [('browse','我的文件'), ('shares','分享管理'), ('trash_page','回收站'), ('settings_page','预览设置')] %}
        <a href="{{ url_for(endpoint) }}"{% if active == endpoint %} aria-current="page"{% endif %}>{{ icon(endpoint) }} {{ label }}</a>
        {% endfor %}
    </nav>
{% set disk = storage_usage() %}<small>已用 {{disk[0]}} / {{disk[1]}}</small><progress aria-label="磁盘使用率" max="100" value="{{disk[2]}}"></progress>
</aside>
{% endif %}
<main>
"""
WORKSPACE_END = "</main>{% if g.can_write %}</div>{% endif %}"

BROWSE_PAGE = '''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>我的文件 · Private File Manager</title><style>'''+BASE_STYLE+'''nav{font-size:13px;color:#666;margin:0 0 18px}.head-title{display:flex;gap:12px;align-items:center}.brand-icon{width:38px;height:38px;border:1px solid #e8e8e8;border-radius:12px;display:grid;place-items:center;font-size:19px}.subtitle{font-size:13px;color:#777;margin-top:2px}.top-links{display:flex;gap:7px;flex-wrap:wrap;margin:18px 0}.top-links a{padding:7px 9px;color:#666;font-size:13px;border-radius:8px}.top-links a:hover{background:#f5f5f5;color:#222}.search-wrap{position:relative;margin:18px 0}.search-wrap svg{position:absolute;left:13px;top:8px;color:#888;font-size:20px}.search-wrap input{width:100%;padding-left:38px;background:#fafafa;border:0}.create-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:16px 0}.upload-form{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.upload-form input[type=file]{max-width:250px;background:#fafafa;font-size:13px;padding:7px}.upload-progress{display:none;width:min(100%,520px);padding:12px 14px;border:1px solid #e8e8e8;border-radius:12px;background:#fbfbfb}.upload-progress.active{display:block}.upload-progress progress{display:block;width:100%;height:8px;margin:8px 0;accent-color:var(--accent)}.upload-progress .progress-meta{display:flex;justify-content:space-between;gap:12px;font-size:12px;color:#666}.create-form{display:flex;gap:8px;flex-wrap:wrap}.create-form input[name=name]{width:220px}.note{font-size:12px;color:#888;width:100%;padding-left:2px}.file-table{margin-top:16px}.file-table th:first-child{width:52%}.file-table th:nth-child(2){width:12%}.file-table td:last-child{white-space:nowrap;color:#666;font-size:13px}.row-menu{display:inline-block;position:relative;white-space:normal}.row-menu summary{list-style:none;cursor:pointer;display:inline-flex;padding:6px 10px;border:1px solid #e8e8e8;border-radius:999px;background:#fff;color:#555}.row-menu summary::-webkit-details-marker{display:none}.row-menu[open] .row-panel{position:absolute;z-index:5;right:0;top:36px;width:min(340px,85vw);padding:14px;background:#fff;border:1px solid #e6e6e6;border-radius:14px;box-shadow:0 12px 32px #0002;display:grid;gap:10px}.row-panel form{display:grid;grid-template-columns:1fr auto;gap:6px}.row-panel input{width:100%;font-size:12px;padding:8px}.row-panel button{font-size:12px;padding:7px 10px}.row-panel label{font-size:11px;color:#888;grid-column:1/-1}.file-name{display:flex;align-items:center;gap:12px;min-width:0}.file-icon{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;background:#f2f4f7;color:#5b6573;flex:none}.file-icon.folder{background:#fff6e8;color:#d69a2d}.file-icon.code{background:#f0f2ff;color:#6875dc}.file-icon.web{background:#fff1eb;color:#e7834f}.file-label{min-width:0}.file-label a{font-weight:550;display:block;overflow:hidden;text-overflow:ellipsis}.file-label small{display:block;font-size:12px;margin-top:2px}.file-table tbody tr:hover{background:#fcfcfc}.logout{padding:7px 11px}.empty{padding:42px 12px;text-align:center;color:#888}.empty b{display:block;color:#444;margin-bottom:5px}@media(max-width:650px){.file-table th:nth-child(2),.file-table td:nth-child(2),.file-table th:nth-child(3),.file-table td:nth-child(3){display:none}.file-table th:first-child{width:auto}.file-table td:last-child{white-space:normal}.create-form input[name=name]{width:100%}.upload-form input[type=file]{max-width:100%}}.file-table .row-delete{display:inline}.row-delete button{color:#a23434;background:transparent;border:0;padding:5px 8px;font-size:13px}.row-delete button:hover{background:#fff1f1}.notice{padding:12px 15px;margin-bottom:16px;border-radius:10px;background:#edf4ff;color:#23476e}.notice.error{background:#fff1f1;color:#962e35}.file-table tbody tr:hover{background:#f4f7fc}.search-wrap input{background:#f2f5fa}.brand-icon{background:#e9efff;color:#284d98;border-color:#dce6ff}.top-links a{background:#f3f6fa}.file-table th{background:#f6f8fc}.file-table td:last-child{line-height:2.1}@media(max-width:650px){.row-menu[open] .row-panel{position:fixed;top:25%;left:5vw;right:auto;width:90vw}}.file-table{table-layout:fixed}.file-table th:first-child{width:auto}.file-table th:nth-child(2){width:9%}.file-table th:nth-child(3){width:150px}.file-table th:last-child{width:37%}.file-table td:nth-child(3){white-space:nowrap;font-size:13px}.file-table td:last-child{white-space:normal}.file-table td:last-child button,.file-table summary{padding:3px 5px;color:#1756c2;background:transparent;border:0}.file-table .row-delete button{color:#b42437}.file-table .file-label small{display:none}.search-wrap{margin:0 0 0 auto;width:min(34vw,340px)}.search-wrap input{border:1px solid var(--line);background:white}.create-tools{margin:0 0 12px}.file-table{margin:0}.upload-progress.active{order:5}
@media(max-width:800px){.file-table th:last-child{width:46%}.file-table th:nth-child(2),.file-table td:nth-child(2),.file-table th:nth-child(3),.file-table td:nth-child(3){display:none}.file-table .file-name{gap:4px}.file-table .file-label a{overflow-wrap:anywhere}.file-table td{padding:9px 3px}.create-tools{gap:4px}.create-tools button{font-size:13px;padding:7px}.logout{font-size:0}.search-wrap{width:46%}}

dialog.action-sheet{width:min(396px,calc(100vw - 32px));padding:24px;line-height:1.5;text-align:left;color:#182946;font-size:14px;box-shadow:0 24px 80px #15234038}
.action-sheet::backdrop{background:#14233d59}
.sheet-heading,.sheet-actions{display:flex;align-items:center;justify-content:space-between;gap:10px}
.sheet-heading h2{font-size:19px;margin:0}
.sheet-name{background:#f3f6fc;border-radius:8px;padding:10px 12px;overflow-wrap:anywhere;margin:16px 0}
.action-sheet form,.action-sheet label{display:grid;gap:8px}
.action-sheet label[hidden]{display:none}
.action-sheet input,.action-sheet select{width:100%}
.sheet-actions{justify-content:flex-end;margin-top:12px;padding-top:14px;border-top:1px solid #e0e6ef}
.file-table td:last-child .sheet-actions button{border:1px solid #dce4f1;border-radius:8px;padding:8px 15px;color:#283850;background:white}
.file-table td:last-child .sheet-actions .sheet-primary{color:white;background:#155eef;border-color:#155eef}
.file-table td:last-child .sheet-actions .sheet-danger{color:white;background:#bc3043;border-color:#bc3043}
.file-table td:last-child .delete-trigger{color:#af293c}
</style>'''+WORKSPACE_START+'''<header><div class="head-title"><div><h1>我的文件</h1></div></div><div class="search-wrap">{{icon("search")}}<input id="search" placeholder="搜索当前目录的文件或文件夹" aria-label="搜索"></div>{% if can_write %}<form method="post" action="{{url_for('logout')}}"><input type="hidden" name="csrf" value="{{csrf()}}"><button class="logout" aria-label="退出登录" title="退出登录">{{icon("logout")}} 退出</button></form>{% else %}<span class="pill">只读访问</span>{% endif %}</header><section>{% for category,message in get_flashed_messages(with_categories=true) %}<div class="notice {{category}}" role="status">{{message}}</div>{% endfor %}{% if crumbs %}<nav><a href="{{root_url}}">我的文件</a>{% for name,rel in crumbs %} <span>›</span> <a href="{{browse_url(rel)}}">{{name}}</a>{% endfor %}</nav>{% endif %}{% if can_write %}<div class="create-tools"><form class="upload-form" id="upload-form" method="post" enctype="multipart/form-data" action="{{create_url}}"><input type="hidden" name="csrf" value="{{csrf()}}"><input type="hidden" name="token" value="{{create_token}}"><input type="hidden" name="directory" value="{{current_dir}}"><input type="hidden" name="operation" value="upload"><input hidden type="file" name="files" multiple required onchange="if(this.files.length)this.form.requestSubmit()"><button class="primary" type="button" id="upload-button" onclick="this.form.files.click()">{{icon("upload")}} 上传</button></form><div class="upload-progress" id="upload-progress" aria-live="polite"><div class="progress-meta"><span id="upload-status">准备上传…</span><span id="upload-percent">0%</span></div><progress id="upload-meter" max="100" value="0"></progress><strong>传输诊断</strong><pre id="upload-log" style="white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px"></pre></div>{% if can_create %}{% for op,label,glyph in [('mkdir','新建文件夹','folderadd'),('touch','新建文件','fileadd')] %}
<button type="button" onclick="document.getElementById('{{op}}').showModal()">{{icon(glyph)}} {{label}}</button>
<dialog id="{{op}}"><h2>{{label}}</h2><form method="post" action="{{create_url}}"><input type="hidden" name="csrf" value="{{csrf()}}"><input type="hidden" name="token" value="{{create_token}}"><input type="hidden" name="directory" value="{{current_dir}}"><input type="hidden" name="operation" value="{{op}}"><input name="name" required maxlength="255" aria-label="名称" placeholder="名称"><button type="button" onclick="this.closest('dialog').close()">取消</button><button class="primary">创建</button></form></dialog>{% endfor %}{% endif %}</div>{% endif %}<table class="file-table"><thead><tr><th><input type="checkbox" id="select-all" aria-label="选择所有可见项目"> 名称</th><th>大小</th><th>修改时间</th><th>操作</th></tr></thead><tbody>{% for f in files %}<tr data-name="{{f.name|lower}}"><td><div class="file-name"><input class="select-item" type="checkbox" aria-label="选择 {{f.name}}"><span class="file-icon {% if f.directory %}folder{% elif f.name.lower().endswith(('.yaml','.yml','.json','.py','.js','.sh','.toml')) %}code{% elif f.name.lower().endswith(('.html','.htm')) %}web{% endif %}">{% if f.directory %}{{icon("browse")}}{% elif f.name.lower().endswith(('.yaml','.yml','.json','.py','.js','.sh','.toml')) %}{{icon("file")}}{% elif f.name.lower().endswith(('.html','.htm')) %}{{icon("code")}}{% else %}{{icon("file")}}{% endif %}</span><div class="file-label"><a href="{{browse_url(f.path)}}">{{f.name}}</a><small>{% if f.directory %}文件夹{% else %}文件{% endif %}</small></div></div></td><td>{{f.size}}</td><td>{{f.date}}</td><td>{% if f.directory %}<a href="{{browse_url(f.path)}}">打开</a>{% else %}<a href="{{f.open_url}}">{{f.open_label}}</a> · <a href="{{f.download_url}}">下载</a>{% if f.edit_url %} · <a href="{{f.edit_url}}">编辑</a>{% endif %}{% endif %}{% if can_write %} · <details class="row-menu"><summary>重命名</summary><div class="row-panel"><form method="post" action="{{url_for('manage',path=f.path)}}"><input type="hidden" name="csrf" value="{{csrf()}}"><input type="hidden" name="op" value="rename"><label>新名称</label><input style="grid-column:1/-1" aria-label="新名称" name="name" value="{{f.name}}" required maxlength="255"><div style="grid-column:1/-1;display:flex;justify-content:flex-end;gap:8px"><button type="button" onclick="this.form.reset();const menu=this.closest('details');menu.open=false;menu.querySelector('summary').focus()">取消</button><button type="submit">保存</button></div></form></div></details> · <button type="button" onclick="document.getElementById('share-{{loop.index}}').showModal()">分享</button><dialog class="action-sheet" id="share-{{loop.index}}" aria-labelledby="share-title-{{loop.index}}">
<div class="sheet-heading"><h2 id="share-title-{{loop.index}}">分享{{"文件夹" if f.directory else "文件"}}</h2><button type="button" aria-label="关闭" onclick="this.closest('dialog').close()">×</button></div>
<p class="sheet-name">{{f.name}}</p>{% if f.directory %}<p>包含子目录及今后新增的文件。</p>{% endif %}
<form method="post" action="{{url_for('manage',path=f.path)}}">
<input type="hidden" name="csrf" value="{{csrf()}}"><input type="hidden" name="op" value="share">
<label>有效期<select name="duration" onchange="const date=this.form.elements.until;date.parentElement.hidden=this.value!=='custom';date.required=!date.parentElement.hidden"><option value="24">1 天</option><option value="168">7 天</option><option value="permanent">永久有效</option><option value="custom">自定义期限</option></select></label>
<label hidden>截止日期<input type="date" name="until"></label>
<div class="sheet-actions"><button type="button" onclick="this.closest('dialog').close()">取消</button><button class="sheet-primary">创建链接</button></div></form></dialog>
<button type="button" class="delete-trigger" onclick="document.getElementById('delete-{{loop.index}}').showModal()">删除</button>
<dialog class="action-sheet" id="delete-{{loop.index}}" aria-labelledby="delete-title-{{loop.index}}">
<div class="sheet-heading"><h2 id="delete-title-{{loop.index}}">删除{{"文件夹" if f.directory else "文件"}}？</h2></div>
<p class="sheet-name">{{f.name}}</p><p>将移入回收站，30 天内可恢复。</p>
<form method="post" action="{{url_for('manage',path=f.path)}}"><input type="hidden" name="csrf" value="{{csrf()}}"><input type="hidden" name="op" value="trash">
<div class="sheet-actions"><button type="button" autofocus onclick="this.closest('dialog').close()">取消</button><button class="sheet-danger">确认删除</button></div></form></dialog>{% endif %}</td></tr>{% else %}<tr><td colspan="4" class="empty"><b>这个文件夹还是空的</b>上传文件或新建文件夹开始整理</td></tr>{% endfor %}</tbody></table><footer>共 {{files|length}} 个项目 <span id="selection-info"></span></footer></section>'''+WORKSPACE_END+'''<script>document.getElementById('search').addEventListener('input',e=>{for(const r of document.querySelectorAll('tr[data-name]'))r.hidden=!r.dataset.name.includes(e.target.value.toLowerCase())})</script><script>
const allItems = document.getElementById('select-all');
const selections = Array.from(document.querySelectorAll('.select-item'));
function updateSelection() {
    const visible = selections.filter(item => !item.closest('tr').hidden);
    const selected = visible.filter(item => item.checked).length;
    allItems.checked = selected > 0 && selected === visible.length;
    allItems.indeterminate = selected > 0 && selected < visible.length;
    document.getElementById('selection-info').textContent = selected ? ' · 已选择 ' + selected + ' 项' : '';
}
allItems.onchange = () => {
    selections.filter(item => !item.closest('tr').hidden).forEach(item => item.checked = allItems.checked);
    updateSelection();
};
selections.forEach(item => item.onchange = updateSelection);
document.getElementById('search').addEventListener('input',updateSelection);
const uploadForm = document.getElementById('upload-form');
if (uploadForm) uploadForm.addEventListener('submit', event => {
    event.preventDefault();
    const files = uploadForm.querySelector('input[type=file]').files;
    if (!files.length) return;
    const xhr = new XMLHttpRequest();
    const button = document.getElementById('upload-button');
    const status = document.getElementById('upload-status');
    const meter = document.getElementById('upload-meter');
    const percent = document.getElementById('upload-percent');
    const log = document.getElementById('upload-log');
    const started = Date.now();
    let sent = 0;
    function record(message) {
        log.textContent += new Date().toLocaleTimeString() + ' · ' + message + '\\n';
    }
    function fail(message) {
        status.textContent = '上传失败';
        record(message + ' · 已传输 ' + sent + ' 字节 · 耗时 ' + ((Date.now()-started)/1000).toFixed(1) + ' 秒');
        button.disabled = false;
    }
    document.getElementById('upload-progress').classList.add('active');
    button.disabled = true;
    meter.value = 0;
    percent.textContent = '0%';
    log.textContent = '';
    status.textContent = '正在上传…';
    record('开始上传 ' + files.length + ' 个文件');
    xhr.upload.onprogress = event => {
        sent = event.loaded;
        if (event.lengthComputable && event.total) {
            meter.value = Math.floor(100 * sent / event.total);
            percent.textContent = meter.value + '%';
            const seconds = Math.max((Date.now() - started) / 1000, .001);
            status.textContent = (sent / 1048576).toFixed(1) + ' / ' + (event.total / 1048576).toFixed(1) + ' MiB · ' + seconds.toFixed(1) + ' 秒 · ' + (sent / seconds / 1048576).toFixed(2) + ' MiB/s';
        }
    };
    xhr.upload.onload = () => {
        status.textContent = '正在等待服务器保存…';
        record('请求已发送，等待服务器响应');
    };
    xhr.onload = () => {
        const body = xhr.response;
        if (xhr.status === 200 && body && body.ok) {
            window.location.assign(body.location);
            return;
        }
        const hints = {403:'登录失效、请求校验失败或目录不可写', 413:'上传大小超过限制', 502:'代理无法连接应用', 504:'代理等待应用超时'};
        fail('HTTP ' + xhr.status + ' · ' + ((body && body.error) || hints[xhr.status] || '服务器未返回上传成功确认'));
    };
    xhr.onerror = () => fail('浏览器未收到 HTTP 响应（状态 0），无法读取代理或服务器错误');
    xhr.ontimeout = () => fail('等待上传响应超时');
    xhr.onabort = () => fail('请求已取消');
    xhr.open('POST', uploadForm.action);
    xhr.setRequestHeader('Accept', 'application/json');
    xhr.responseType = 'json';
    xhr.timeout = 900000;
    xhr.send(new FormData(uploadForm));
});
</script></html>'''

PREVIEW_PAGE = r'''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{name}} - 在线预览</title><style>'''+BASE_STYLE+r'''pre{white-space:pre;overflow:auto;background:#101827;color:#e5edf8;padding:18px;border-radius:10px;line-height:1.65;font:13px ui-monospace,SFMono-Regular,Consolas,monospace;tab-size:2}.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}.line{display:flex}.ln{display:inline-block;min-width:42px;padding-right:14px;text-align:right;color:#718096;user-select:none}.code{white-space:pre}.hint{font-size:13px;color:#64748b}.tok-key{color:#8ecbff}.tok-str{color:#a7e3a1}.tok-comment{color:#8b98aa}.tok-bool{color:#e6bd78}.tok-num{color:#d6a8ff}</style>'''+WORKSPACE_START+r'''<header><div><small>ONLINE PREVIEW · {{ext|upper}}</small><h1>{{name}}</h1></div><span class="pill">在线预览</span></header><section><div class="toolbar"><a href="{{back_url}}">← 返回文件列表</a><a href="{{download_url}}">下载原文件</a>{% if edit_url %}<a href="{{edit_url}}">编辑文件</a>{% endif %}<button id="copy">复制全部内容</button></div><p class="hint">{{size}} · UTF-8 文本 · 不执行文件内容</p><pre id="source">{% for line in lines %}<span class="line">{% if line_numbers %}<span class="ln">{{loop.index}}</span>{% endif %}<span class="code">{{line}}</span></span>{% endfor %}</pre></section>'''+WORKSPACE_END+r'''<script>document.getElementById('copy').addEventListener('click',async()=>{try{await navigator.clipboard.writeText({{content_json|tojson}});document.getElementById('copy').textContent='已复制'}catch(e){document.getElementById('copy').textContent='复制失败'}})</script><script>if({{prefs().highlight|tojson}}) for(const el of document.querySelectorAll('.code')){const s=el.textContent;const esc=x=>x.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');const re=/(#.*$|\/\/.*$|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\b(?:true|false|null|yes|no|on|off)\b|\b\d+(?:\.\d+)?\b|^[ \t]*[\w.-]+(?=\s*:))/gim;let out='',last=0;for(const m of s.matchAll(re)){out+=esc(s.slice(last,m.index));const t=m[0],c=/^(#|\/\/)/.test(t)?'tok-comment':/^[\"']/.test(t)?'tok-str':/^(true|false|null|yes|no|on|off)$/i.test(t)?'tok-bool':/^\d/.test(t)?'tok-num':'tok-key';out+='<span class="'+c+'">'+esc(t)+'</span>';last=m.index+t.length}el.innerHTML=out+esc(s.slice(last))}</script></html>'''

SETTINGS_PAGE = '''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>在线预览设置</title><style>'''+BASE_STYLE+'''.settings-list{display:grid;gap:14px;margin-bottom:18px}.settings-list label{display:flex;align-items:center;justify-content:space-between;max-width:420px}.settings-list select{width:55%}label.item{display:inline-flex;align-items:center;gap:7px;padding:9px 12px;border:1px solid #e2e8f0;border-radius:9px;margin:5px 5px 5px 0}input[type=checkbox]{width:17px;height:17px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px} .field{display:flex;align-items:center;gap:12px;margin:15px 0}</style>'''+WORKSPACE_START+'''<header><div><h1>预览设置</h1></div><a href="{{back_url}}">返回文件库</a></header><form method="post" action="{{save_url}}"><input type="hidden" name="csrf" value="{{csrf()}}"><section><div class="settings-list">{% for key,label,choices in [('mode','默认预览方式',[('auto','自动识别'),('download','下载')]),('theme','编辑器主题',[('dark','深色'),('light','浅色')]),('font_size','字体大小',[(12,'12 px'),(14,'14 px'),(16,'16 px'),(18,'18 px'),(20,'20 px'),(22,'22 px')])] %}<label>{{label}} <select name="{{key}}">{% for value,text in choices %}<option value="{{value}}" {% if prefs()[key]==value %}selected{% endif %}>{{text}}</option>{% endfor %}</select></label>{% endfor %}<label><input type="checkbox" name="highlight" {% if prefs().highlight %}checked{% endif %}>代码高亮</label></div><details><summary>文件扩展名与预览大小</summary><p class="muted">勾选后，文件将使用安全的纯文本/代码阅读器打开，不会执行文件内容。</p><div class="grid">{% for ext in supported %}<label class="item"><input type="checkbox" name="extensions" value="{{ext}}" {% if ext in selected %}checked{% endif %}> .{{ext}}</label>{% endfor %}</div><div class="field"><label>新增扩展名 <input name="extra_extensions" placeholder="例如: go, r, cfg"></label></div><div class="field"><label for="max_mb">单个文件最大预览大小（MB）</label><input id="max_mb" name="max_mb" type="number" min="1" max="50" value="{{max_mb}}"></div></details><div class="field"><label><input type="checkbox" name="line_numbers" {% if line_numbers %}checked{% endif %}> 显示行号</label></div><p class="hint">HTML/HTM 仍使用独立沙箱预览，不进入普通文本阅读器。图片、视频、音频和 PDF 继续使用浏览器原生预览策略。</p><button type="submit">保存预览设置</button></section></form>'''+WORKSPACE_END+'''</html>'''

@app.route('/_settings', methods=['GET','POST'])
def settings_page():
    if not g.can_write: abort(403)
    global SETTINGS
    if request.method == 'POST':
        selected = request.form.getlist('extensions') + re.split(r"[,\s]+", request.form.get("extra_extensions", ""))
        selected = sorted({x.lower().lstrip('.') for x in selected if re.fullmatch(r'[a-zA-Z0-9_+-]{1,32}', x.lstrip('.'))})
        try: max_mb = max(1, min(50, int(request.form.get('max_mb','5'))))
        except ValueError: max_mb = 5
        SETTINGS = {'extensions':selected,'max_mb':max_mb,'theme':'light' if request.form.get('theme')=='light' else 'dark','mode':'download' if request.form.get('mode')=='download' else 'auto','font_size':int(request.form.get('font_size','14')) if request.form.get('font_size') in ('12','14','16','18','20','22') else 14,'highlight':'highlight' in request.form,'line_numbers':request.form.get('line_numbers') == 'on'}
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = SETTINGS_FILE.with_suffix('.tmp')
        tmp.write_text(json.dumps(SETTINGS, ensure_ascii=False, indent=2), encoding='utf-8')
        os.chmod(tmp, 0o600); tmp.replace(SETTINGS_FILE)
        return redirect(with_key('settings_page'))
    return render_template_string(SETTINGS_PAGE, supported=sorted(set(SUPPORTED_EXTENSIONS) | set(SETTINGS['extensions'])), selected=SETTINGS['extensions'], max_mb=SETTINGS['max_mb'], line_numbers=SETTINGS['line_numbers'], back_url=with_key('browse'), save_url=with_key('settings_page'))

@app.route('/_preview/<path:path>')
def preview_text(path):
    p = resolve(path)
    if not p.is_file(): abort(404)
    ext = p.suffix.lower().lstrip('.')
    if ext not in SETTINGS['extensions'] or ext in {'html','htm'}: abort(404)
    if p.stat().st_size > SETTINGS['max_mb'] * 1024 * 1024: abort(413, '文件超过在线预览大小限制')
    try: content = p.read_text(encoding='utf-8-sig')
    except UnicodeDecodeError: abort(415, '文件不是有效的 UTF-8 文本')
    except OSError: abort(404)
    lines = content.splitlines() or ['']
    return render_template_string(PREVIEW_PAGE, name=p.name, ext=ext, lines=lines, line_numbers=SETTINGS['line_numbers'], content_json=content, edit_url=with_key('edit_text',path=path) if editable(p) else None, size=human_size(p.stat().st_size), back_url=with_key('browse', path=path) if g.shared else with_key('browse', path=p.parent.relative_to(ROOT).as_posix() if p.parent != ROOT else ''), download_url=with_key('browse', path=path, download=1))

@app.route('/', defaults={'path':''})
@app.route('/<path:path>')
def browse(path):
    p = resolve(path)

    if p.is_file():
        if SETTINGS["mode"]=="download": return send_file(p,as_attachment=True,conditional=True)
        ext = p.suffix.lower().lstrip('.')
        mime = mimetypes.guess_type(p.name)[0] or 'application/octet-stream'
        if ext in {'html','htm'}:
            mode = MODES['html']
            if mode == 'inline' and request.args.get('download') != '1':
                response = send_file(p, mimetype='text/html; charset=utf-8', as_attachment=False, conditional=True)
                response.headers['Content-Security-Policy'] = "sandbox; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; media-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
                response.headers['Content-Disposition'] = 'inline'
                return response
        elif mime == 'application/pdf': mode = MODES['pdf']
        elif mime.startswith('image/'): mode = MODES['image']
        elif mime.startswith('video/'): mode = MODES['video']
        elif mime.startswith('audio/'): mode = MODES['audio']
        else: mode = MODES['default']
        if ext in SETTINGS['extensions'] and ext not in {'html','htm'} and request.args.get('download') != '1':
            return redirect(with_key('preview_text', path=path))
        force = request.args.get('download') == '1' or mode == 'download' or mime == 'image/svg+xml'
        inline_types = ('image/','video/','audio/')
        return send_file(p, mimetype=mime if mime.startswith(inline_types) or mime == 'application/pdf' else 'application/octet-stream', as_attachment=force, conditional=True)
    if not p.is_dir(): abort(404)
    files=[]
    try:
        for child in p.iterdir():
            if child.name.startswith('.') or child.is_symlink(): continue
            try:
                if not (child.is_dir() or child.is_file()): continue
                st=child.stat(); is_dir=child.is_dir(); rel=child.relative_to(ROOT).as_posix()
                ext=child.suffix.lower().lstrip('.')
                can_preview=not is_dir and (ext in SETTINGS['extensions'] or ext in {'html','htm'} or mimetypes.guess_type(child.name)[0] in {'application/pdf'} or (mimetypes.guess_type(child.name)[0] or '').startswith(('image/','video/','audio/')))
                files.append({'name':child.name,'path':rel,'directory':is_dir,'size':'—' if is_dir else human_size(st.st_size),'date':datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M'),'open_url':with_key('browse',path=rel),'download_url':with_key('browse',path=rel,download=1),'open_label':'预览' if can_preview else '打开/下载','edit_url':with_key('edit_text',path=rel) if not is_dir and editable(child) else None})
            except OSError: continue
    except PermissionError: abort(403)
    files.sort(key=lambda f:(not f['directory'],f['name'].casefold()))
    base = g.share_root if g.shared else ROOT
    parts=p.relative_to(base).parts
    crumbs=[(name,(base.joinpath(*parts[:i+1])).relative_to(ROOT).as_posix()) for i,name in enumerate(parts)]
    return render_template_string(BROWSE_PAGE, files=files, crumbs=crumbs, root_url=with_key('browse',path=base.relative_to(ROOT).as_posix() if base != ROOT else ''), browse_url=lambda rel:with_key('browse',path=rel), settings_url=with_key('settings_page'), can_write=g.can_write, can_create=g.can_write and os.access(p,os.W_OK|os.X_OK), current_dir=path, create_url=with_key('create_item'), create_token=create_token(path))


# 编辑仅允许已启用的文本扩展名及明确授权的路径。
EDIT_ENABLED = os.environ.get('EDIT_ENABLED', 'false').lower() == 'true'
EDIT_LIMIT = 1024 * 1024
EDIT_EXTENSIONS = set(os.environ.get('EDIT_EXTENSIONS', 'yaml,yml,json,xml,csv,tsv,txt,log,md,ini,conf,toml,py,js,sh,sql,html,htm,css').lower().split(','))

def editable(p):
    return (g.can_write and EDIT_ENABLED and p.is_file() and p.suffix.lower().lstrip('.') in EDIT_EXTENSIONS
            and p.stat().st_uid == os.getuid() and p.stat().st_size <= EDIT_LIMIT and os.access(p, os.W_OK) and os.access(p.parent, os.W_OK | os.X_OK))

def edit_token(path):
    return hmac.new(WRITE_KEY.encode(), ('edit:' + path).encode(), hashlib.sha256).hexdigest()

EDIT_PAGE = """<!doctype html><html lang=zh-CN><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>编辑 {{name}}</title><style>"""+BASE_STYLE+"""textarea{width:100%;min-height:65vh;resize:vertical;background:#101827;color:#e5edf8;border:0;border-radius:10px;padding:18px;font:14px/1.6 ui-monospace,monospace;tab-size:2;white-space:pre;overflow:auto}.toolbar{display:flex;gap:15px;align-items:center;flex-wrap:wrap;margin:15px 0}.editor-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.editor-grid>*{min-width:0}.editor-grid pre{height:65vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7fc;border-radius:10px;padding:18px;margin:0}@media(max-width:800px){.editor-grid{grid-template-columns:1fr}.editor-grid pre{height:32vh}}</style>"""+WORKSPACE_START+"""<header><div><small>TEXT EDITOR</small><h1>{{name}}</h1></div><a href="{{back}}">取消 / 返回</a></header><section><p class=muted>UTF-8 · 保存前自动备份 · 不执行代码</p><form method=post action="{{action}}" id=editor><input type="hidden" name="csrf" value="{{csrf()}}"><input type=hidden name=token value="{{token}}"><input type=hidden name=version value="{{version}}"><div class="editor-grid"><div><label for="content">源文件</label><textarea style="font-size:{{prefs().font_size}}px;{% if prefs().theme=='light' %}background:white;color:#142341{% endif %}" name=content id=content spellcheck=false wrap=off></textarea></div><div><div class="toolbar"><button type="button" id="show-preview">预览</button><button type="button" id="show-outline">大纲</button></div><pre id="text-preview" aria-label="预览内容"></pre><iframe id="html-preview" title="HTML 预览" sandbox referrerpolicy="no-referrer" style="width:100%;height:65vh;border:0" hidden></iframe></div></div><div class=toolbar><button class="primary" type=submit>保存修改</button><span id=status>尚未修改</span></div></form></section>"""+WORKSPACE_END+"""<script>const e=document.getElementById('content'), initial={{content|tojson}};e.value=initial;const preview=document.getElementById("text-preview");const frame=document.getElementById("html-preview");
let outline=false;
function inertHeadings(source){const template=document.createElement("template");template.innerHTML=source;return template.content}
function refreshPreview(){
    const html=/[.]html?$/i.test({{name|tojson}});
    frame.hidden=outline || !html;
    preview.hidden=!frame.hidden;
    if(outline){
        const headings=html ? Array.from(inertHeadings(e.value).querySelectorAll("h1,h2,h3,h4,h5,h6"),node=>node.textContent) : e.value.split(String.fromCharCode(10)).filter(line=>/^(#{1,6} |def |class |function )/.test(line));
        preview.textContent=headings.join(String.fromCharCode(10)) || "暂无标题";
    }else if(html){
        frame.srcdoc=`<meta http-equiv=Content-Security-Policy content="default-src 'none';style-src 'unsafe-inline';form-action 'none'">`+e.value;
    }else preview.textContent=e.value;
}
document.getElementById("show-preview").onclick=()=>{outline=false;refreshPreview()};
document.getElementById("show-outline").onclick=()=>{outline=true;refreshPreview()};
refreshPreview();e.addEventListener("input",refreshPreview);let saving=false;e.addEventListener('input',()=>document.getElementById('status').textContent=e.value===initial?'尚未修改':'有未保存修改');document.getElementById('editor').addEventListener('submit',()=>saving=true);window.addEventListener('beforeunload',x=>{if(!saving&&e.value!==initial){x.preventDefault();x.returnValue=''}});e.addEventListener('keydown',x=>{if(x.key==='Tab'){x.preventDefault();e.setRangeText('  ',e.selectionStart,e.selectionEnd,'end');e.dispatchEvent(new Event('input'))}if((x.ctrlKey||x.metaKey)&&x.key==='s'){x.preventDefault();document.getElementById('editor').requestSubmit()}})</script></html>"""

@app.route('/_edit/<path:path>', methods=['GET','POST'])
def edit_text(path):
    p = resolve(path)
    if not editable(p): abort(403, '文件未授权编辑或超过 1 MB')
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with (STATE_DIR / 'edit.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        p = resolve(path)
        if not editable(p): abort(403)
        try:
            with p.open('rb') as f: old = f.read(EDIT_LIMIT + 1)
            if len(old)>EDIT_LIMIT or b'\x00' in old: abort(415)
            content = old.decode('utf-8-sig')
        except UnicodeDecodeError: abort(415, '仅支持 UTF-8 文本')
        version = hashlib.sha256(old).hexdigest()
        if request.method == 'POST':
            if request.content_length is None or request.content_length > 4*EDIT_LIMIT: abort(413)
            if not hmac.compare_digest(request.form.get('token',''), edit_token(path)): abort(403)
            if request.form.get('version') != version: abort(409, '文件已经被修改，请返回并重新打开编辑器')
            if 'content' not in request.form: abort(400)
            new = request.form['content'].replace('\r\n','\n').replace('\r','\n')
            if b'\r\n' in old: new = new.replace('\n','\r\n')
            data = (b'\xef\xbb\xbf' if old.startswith(b'\xef\xbb\xbf') else b'') + new.encode('utf-8')
            if len(data)>EDIT_LIMIT or b'\x00' in data: abort(413)
            if data != old:
                backup = STATE_DIR / 'edit-backups' / hashlib.sha256(path.encode()).hexdigest()
                backup.mkdir(parents=True, exist_ok=True, mode=0o700)
                ident = datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(6)
                with (backup / (ident+'.bak')).open('xb') as f: f.write(old)
                with (backup / (ident+'.path')).open('x',encoding='utf-8') as f: f.write(path)
                # Replace atomically; copy permission bits and ACL xattrs when possible.
                fd,tmp = tempfile.mkstemp(prefix='.pfb-edit-',dir=p.parent)
                try:
                    with os.fdopen(fd,'wb') as f:
                        f.write(data); f.flush(); os.fsync(f.fileno())
                    st=p.stat()
                    os.chmod(tmp,stat.S_IMODE(st.st_mode)&0o777)
                    if st.st_uid != os.getuid() or st.st_gid != os.stat(tmp).st_gid:
                        abort(403,'原子保存要求文件归 privatefiles 所有；请由管理员授权')
                    for attr in os.listxattr(p):
                        if attr.startswith('system.posix_acl_') or attr.startswith('user.'):
                            os.setxattr(tmp,attr,os.getxattr(p,attr))
                    if resolve(path).read_bytes()!=old: abort(409)
                    os.replace(tmp,p)
                finally:
                    if os.path.exists(tmp): os.unlink(tmp)
            return redirect(with_key('browse',path=path))
        return render_template_string(EDIT_PAGE,name=p.name,content=content,version=version,token=edit_token(path),action=with_key('edit_text',path=path),back=with_key('browse',path=path))


UPLOAD_LIMIT = 512 * 1024 * 1024

def create_token(path):
    return hmac.new(WRITE_KEY.encode(), ('create:'+path).encode(), hashlib.sha256).hexdigest()

def valid_name(name):
    if not name or name.startswith('.') or name in {'_settings','_create','_edit','_preview','_login','_logout','_manage','_shares','_trash'} or '/' in name or chr(92) in name or any(ord(c)<32 or ord(c)==127 for c in name) or len(name.encode())>255 or name.strip()!=name:
        abort(400, '无效文件名称')
    return name

@app.errorhandler(HTTPException)
def upload_http_error(error):
    if request.endpoint == 'create_item' and request.headers.get('Accept') == 'application/json':
        return jsonify(error=error.description), error.code
    return error


@app.post('/_create')
def create_item():
    if not g.can_write: abort(403)
    path=request.form.get('directory','')
    if not hmac.compare_digest(request.form.get('token',''),create_token(path)): abort(403)
    p=resolve(path)
    if not p.is_dir() or not os.access(p,os.W_OK|os.X_OK): abort(403,'目录没有写入权限')
    op=request.form.get('operation')
    if op not in {'upload','mkdir','touch'}: abort(400)
    # Open directory without following symlinks in any component.
    fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in p.relative_to(ROOT).parts:
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=nxt
        if op=='mkdir':
            os.mkdir(valid_name(request.form.get('name','')),0o750,dir_fd=fd)
        elif op=='touch':
            name=valid_name(request.form.get('name',''))
            os.close(os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o640,dir_fd=fd))
        else:
            files=request.files.getlist('files')
            if not files or len(files)>50: abort(400,'请选择 1–50 个文件')
            names=[valid_name(f.filename) for f in files]
            if len(set(names))!=len(names): abort(409,'上传文件名称重复')
            for name in names:
                try: os.stat(name,dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError: continue
                abort(409,'同名文件已存在')
            for name,f in zip(names,files):
                tmp='.pfb-upload-'+secrets.token_hex(16)
                out=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o640,dir_fd=fd)
                try:
                    with os.fdopen(out,'wb') as dest:
                        size=0
                        while True:
                            chunk=f.stream.read(1024*1024)
                            if not chunk: break
                            size+=len(chunk)
                            if size>UPLOAD_LIMIT: abort(413)
                            dest.write(chunk)
                        dest.flush(); os.fsync(dest.fileno())
                    os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
                finally: os.unlink(tmp,dir_fd=fd)
    except FileExistsError: abort(409,'同名文件或目录已存在；不会覆盖')
    except PermissionError: abort(403,'目录没有写入权限')
    except OSError: abort(400,'无法写入，请检查磁盘空间和目录权限')
    finally: os.close(fd)
    location = with_key('browse', path=path)
    if op == 'upload' and request.headers.get('Accept') == 'application/json':
        return jsonify(ok=True, location=location)
    return redirect(location)

SHELL='<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>'+BASE_STYLE+'</style>'+WORKSPACE_START+'<header><h1>{{ title }}</h1><a href="/">文件库</a></header><section>'
def page(title,body,**kw): return render_template_string(SHELL+body+'</section>'+WORKSPACE_END+'</html>',title=title,**kw)
TOKEN='<input type="hidden" name="csrf" value="{{csrf()}}">'
MANAGE_PAGE = """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>管理文件</title><style>"""+BASE_STYLE+''' .manage-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px}.manage-head h1{font-size:22px;overflow-wrap:anywhere}.manage-head a{color:#777;font-size:13px}.manage-card{margin-top:18px}.manage-section{padding:18px 0;border-bottom:1px solid #eee}.manage-section:last-child{border:0;padding-bottom:0}.manage-section h2{font-size:14px;margin:0 0 5px}.manage-section p{font-size:12px;color:#888;margin:0 0 13px}.manage-form{display:grid;grid-template-columns:1fr 1fr;gap:10px}.manage-form input,.manage-form select{width:100%;min-height:42px}.manage-form button{justify-self:start}.danger{color:#a13e35!important;border-color:#f1d3d0!important}.danger:hover{background:#fff7f6!important}@media(max-width:600px){.manage-form{grid-template-columns:1fr}.manage-head h1{font-size:18px}}</style>'''+WORKSPACE_START+'''<header class="manage-head"><div><small>文件管理</small><h1>{{name}}</h1></div><a href="{{back_url}}">← 返回文件列表</a></header><section class="manage-card"><div class="manage-section"><h2>整理文件</h2><p>名称不能包含路径分隔符。</p><form class="manage-form" method="post">'''+TOKEN+'''<input type="hidden" name="op" value="rename"><input name="name" value="{{name}}" aria-label="新名称" required maxlength="255"><div><a class="button" href="{{back_url}}">取消</a> <button>保存新名称</button></div></form></div><div class="manage-section" id="share"><h2>只读分享</h2><p>分享范围为{{ "当前文件" if file else "此目录及其子目录（含今后新增的文件）" }}，可随时撤销。</p><form class="manage-form" method="post">'''+TOKEN+'''<input type="hidden" name="op" value="share"><select name="duration"><option value="24">1 天</option><option value="72">3 天</option><option value="168">7 天</option><option value="720">30 天</option><option value="permanent">永久有效</option><option value="custom">自定义截止日期</option></select><input aria-label="自定义截止日期（服务器时间）" type="date" name="until"><button class="primary">创建分享链接</button></form></div><div class="manage-section" id="trash"><h2>回收站</h2><p>删除后保留 30 天，在此期间可以恢复。</p><form method="post" onsubmit="return confirm('移入回收站？')">'''+TOKEN+'''<input type="hidden" name="op" value="trash"><button class="danger">{{icon("trash_page")}} 删除</button></form></div></section>'''+WORKSPACE_END+'''</html>'''
LOGIN_PAGE = '''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>安全登录 · 私人文件库</title><style>
.folder-mark{width:23px;height:16px;background:#f8bb35;border-radius:4px;position:relative}.folder-mark::before{content:"";position:absolute;left:2px;top:-3px;width:9px;height:5px;border-radius:3px;background:inherit}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 50% 0%,#dce8ff 0,transparent 58%),#f3f7ff;color:#142341;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;display:grid;place-items:center;padding:24px}.login-shell{width:min(100%,420px)}.brand{display:flex;align-items:center;justify-content:center;gap:11px;margin-bottom:24px}.brand-mark{width:42px;height:42px;border:1px solid #e7e7e7;background:#fff;border-radius:14px;display:grid;place-items:center;font-size:20px;box-shadow:0 3px 12px #00000008}.brand-name{font-size:15px;font-weight:650;letter-spacing:-.2px}.brand-caption{font-size:12px;color:#858585;margin-top:1px}.card{background:#fff;border:1px solid #e8e8e8;border-radius:20px;padding:32px;box-shadow:0 16px 48px #0000000a}.eyebrow{font-size:11px;letter-spacing:1.5px;font-weight:650;color:#888}.card h1{font-size:24px;letter-spacing:-.55px;margin:5px 0 5px}.intro{color:#777;font-size:14px;margin:0 0 24px}.field{margin:16px 0}.field label{display:block;font-size:13px;font-weight:550;margin-bottom:7px}.field input{width:100%;height:46px;border:1px solid #e4e4e4;border-radius:11px;background:#fff;padding:0 13px;font:inherit;outline:none;transition:border-color .15s,box-shadow .15s}.field input:focus{border-color:#155eef;box-shadow:0 0 0 3px #155eef24}.field input::placeholder{color:#aaa}.submit{width:100%;height:46px;margin-top:8px;border:0;border-radius:11px;background:#155eef;color:white;font-family:inherit;font-size:14px;font-weight:550;cursor:pointer;transition:background .15s,transform .15s}.submit:hover{background:#114cc5}.submit:active{transform:scale(.99)}.error{border:1px solid #f1d3d0;background:#fff7f6;color:#a13e35;border-radius:10px;padding:10px 12px;font-size:13px;margin-bottom:16px}.secure{display:flex;justify-content:center;align-items:center;gap:7px;color:#888;font-size:12px;margin-top:18px}.lock{font-size:13px}.foot{text-align:center;color:#999;font-size:12px;margin-top:18px}@media(max-width:480px){body{padding:18px}.card{padding:26px 22px;border-radius:17px}}
</style><main class="login-shell"><div class="brand"><div class="brand-mark"><span class="folder-mark" aria-hidden="true"></span></div><div><div class="brand-name">私人文件库</div></div></div><section class="card"><h1>登录</h1>{% if error %}<div class="error" role="alert">{{error}}</div>{% endif %}<form method="post" autocomplete="on">'''+TOKEN+'''<div class="field"><label for="username">用户名</label><input id="username" name="username" autocomplete="username" required placeholder="输入管理员用户名" autofocus></div><div class="field"><label for="password">密码</label><input id="password" type="password" name="password" autocomplete="current-password" required placeholder="输入登录密码"></div><button class="submit" type="submit">登录</button></form><div class="secure">连接受保护 · 请确认通过 HTTPS 访问</div></section></main></html>'''
@app.route('/_login',methods=['GET','POST'])
def login():
    # Persistent global throttling, independent of IP spoofing; deliberately small single-admin service.
    if request.method=='POST':
        if request.headers.get('Sec-Fetch-Site') in ('cross-site','same-site'): abort(403)
        if not csrf() or not hmac.compare_digest(request.form.get('csrf',''),csrf()): abort(403)
        with (STATE_DIR/'login.lock').open('a+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            lock.seek(0); vals=json.loads(lock.read() or '[]'); vals=[v for v in vals if v>time.time()-300]
            if len(vals)>=10: abort(429,'尝试过多，请五分钟后重试')
            ok=check_password_hash(ADMIN_HASH,request.form.get('password','')[:1024]) and request.form.get('username')==ADMIN_USER
            lock.seek(0); lock.truncate(); json.dump([] if ok else vals+[time.time()],lock); lock.flush()
            if ok:
                session.clear(); session.permanent=True; session['auth']=hashlib.sha256(ADMIN_HASH.encode()).hexdigest(); session['csrf']=secrets.token_urlsafe(32)
                return redirect('/')
        error='用户名或密码错误'
    else: error=''
    if not csrf(): session['csrf']=secrets.token_urlsafe(32)
    return render_template_string(LOGIN_PAGE,error=error)

@app.post('/_logout')
def logout():
    session.clear(); return redirect(url_for('login'))

def parent_rel(p): return '' if p.parent==ROOT else p.parent.relative_to(ROOT).as_posix()

@app.route('/_manage/<path:path>',methods=['GET','POST'])
def manage(path):
    if not g.can_write: abort(403)
    p=resolve(path)
    if p==ROOT: abort(400)
    if request.method=='POST':
        op=request.form.get('op')
        if op=='share':
            if not (p.is_file() or p.is_dir()): abort(400)
            duration=request.form.get('duration','24')
            if duration=='permanent': expires=-1
            elif duration=='custom':
                try: expires=int(datetime.fromisoformat(request.form.get('until','')+'T23:59:59').timestamp())
                except (ValueError, OverflowError, OSError): abort(400,'请选择有效日期')
                if expires <= time.time(): abort(400,'日期已过期')
            else:
                try: hours=int(duration)
                except ValueError: abort(400)
                if not 1<=hours<=720: abort(400)
                expires=int(time.time()+hours*3600)
            token=secrets.token_urlsafe(32)
            with db() as c:
                c.execute('INSERT INTO shares VALUES (?,?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),path,expires,f'{p.stat().st_dev}:{p.stat().st_ino}'))
                c.execute('INSERT INTO share_dates VALUES (?,?)',(hashlib.sha256(token.encode()).hexdigest(),int(time.time())))
            base = os.environ.get('PFB_PUBLIC_URL', '').rstrip('/')
            link = base + url_for('browse', path=path, key=token)
            download = base + url_for('browse', path=path, key=token, download=1) if p.is_file() else None
            return page('分享链接已生成', """
<style>
.share-result{display:grid;gap:14px;max-width:760px}
.share-card{padding:14px;border:1px solid #dce5f2;border-radius:12px;background:#f7faff}
.share-card h2{font-size:15px;margin:0 0 4px}
.share-card p{margin:0 0 12px}
.share-copy{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.share-copy input{flex:1 1 240px}
.share-copy button{white-space:nowrap}
</style>
<div class="share-result">
<p class="muted">持有链接的人可读取分享范围内的内容。</p>
{% for id,title,hint,url,action in [('share-link','分享链接','打开浏览或预览页面',link,'复制分享链接'),('download-link','下载链接','打开后直接下载文件',download,'复制下载链接')] %}
{% if url %}
<div class="share-card">
<h2><label for="{{id}}">{{title}}</label></h2><p class="muted">{{hint}}</p>
<div class="share-copy"><input id="{{id}}" value="{{url}}" readonly spellcheck="false">
<button class="primary" type="button" data-copy="{{id}}">{{action}}</button></div>
</div>
{% endif %}
{% endfor %}
{% if not download %}<small>文件夹分享支持浏览和逐个下载文件。</small>{% endif %}
<div id="copy-status" role="status"></div>
<a href="{{url_for('shares')}}">返回分享管理</a>
</div>
<script>
for (const button of document.querySelectorAll('[data-copy]')) {
    button.addEventListener('click', async () => {
        const field = document.getElementById(button.dataset.copy);
        const status = document.getElementById('copy-status');
        try {
            await navigator.clipboard.writeText(new URL(field.value, window.location.origin).href);
            status.textContent = button.dataset.copy === 'download-link' ? '下载链接已复制' : '分享链接已复制';
        } catch {
            field.focus();
            field.select();
            status.textContent = '请手动复制已选中的链接';
        }
    });
}
</script>
""", link=link, download=download)
        with (STATE_DIR/'edit.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            p=resolve(path); old_parent=parent_rel(p)
            try:
                if op=='trash':
                    # Hidden trash directory within shared filesystem, not routable.
                    trash=ROOT/'.pfb-trash'; trash.mkdir(mode=0o700,exist_ok=True)
                    if trash.is_symlink() or trash.stat().st_uid!=os.getuid(): abort(403)
                    ident=secrets.token_hex(20); os.rename(p,trash/ident)
                    try:
                        with db() as c:
                            c.execute('INSERT INTO trash VALUES (?,?,?)',(ident,path,int(time.time())))
                            c.execute('INSERT INTO retention VALUES (?,?)',(ident,int(time.time())+30*86400))
                    except Exception:
                        os.rename(trash/ident,p); raise
                elif op in ('rename','move','copy'):
                    dest= p.parent if op=='rename' else resolve(request.form.get('directory',''))
                    if not dest.is_dir(): abort(400)
                    name=valid_name(request.form.get('name','') or p.name); target=dest/name
                    if op == 'rename' and target == p:
                        flash('名称未更改。', 'info')
                        return redirect(url_for('browse', path=old_parent), code=303)
                    if target.exists() or target.is_symlink():
                        flash('此名称已被占用，请换一个名称。', 'error')
                        return redirect(url_for('browse', path=old_parent), code=303)
                    if target.is_relative_to(p): abort(400,'不能移动到自身子目录')
                    if op=='copy':
                        if not p.is_file(): abort(400,'复制暂支持单文件')
                        with p.open('rb') as src, target.open('xb') as out: shutil.copyfileobj(src,out)
                    else: os.rename(p,target)
                else: abort(400)
                if op!='copy':
                    with db() as c: c.execute('DELETE FROM shares WHERE path=? OR substr(path,1,?)=?',(path,len(path)+1,path+'/'))
            except OSError: abort(403,'操作失败，请检查权限、磁盘或文件系统')
        return redirect(url_for('browse',path=old_parent))
    return render_template_string(MANAGE_PAGE, name=p.name, file=p.is_file(), back_url=url_for('browse',path=parent_rel(p)))

@app.route('/_shares',methods=['GET','POST'])
def shares():
    if not g.can_write: abort(403)
    with db() as c:
        if request.method=='POST': c.execute('DELETE FROM shares WHERE digest=?',(request.form.get('id',''),)); return redirect(url_for('shares'))
        rows=c.execute('SELECT digest,path,expires,created FROM shares LEFT JOIN share_dates USING(digest) ORDER BY created DESC').fetchall()
    mode=request.args.get('filter','all')
    rows=[r for r in rows if mode=='all' or (mode=='permanent')==(r[2]==-1)]
    display = []
    for digest, path, expires, created in rows:
        key = "s." + share_signer.dumps(digest)
        base = os.environ.get("PFB_PUBLIC_URL", "").rstrip("/")
        url = base + url_for("browse", path=path, key=key)
        display.append((digest, path, "永久有效" if expires == -1 else datetime.fromtimestamp(expires).strftime("%Y-%m-%d %H:%M"),
                        datetime.fromtimestamp(created).strftime("%Y-%m-%d %H:%M") if created else "—", url))
    return page("分享管理", """<nav class="toolbar"><a href="?filter=all">全部</a><a href="?filter=permanent">永久有效</a><a href="?filter=limited">限时有效</a></nav>
    <table><tr><th>分享内容</th><th>链接</th><th>有效期</th><th>创建时间</th><th>操作</th></tr>
    {% for id,path,expiry,date,url in rows %}<tr><td>{{path}}</td><td><button type="button" data-copy="{{url}}">复制链接</button></td>
    <td>{{expiry}}</td><td>{{date}}</td><td><form method="post">""" + TOKEN + """<input type="hidden" name="id" value="{{id}}"><button class="danger">撤销分享</button></form></td></tr>
    {% else %}<tr><td colspan="5">暂无分享</td></tr>{% endfor %}</table>
    <script>for(const btn of document.querySelectorAll('[data-copy]')) btn.onclick=async()=>{
        const url=new URL(btn.dataset.copy,location.origin).href;
        try{await navigator.clipboard.writeText(url);btn.textContent='已复制'}catch{prompt('复制分享链接',url)}
    }</script>""", rows=display)


@app.route('/_trash',methods=['GET','POST'])
def trash_page():
    if not g.can_write: abort(403)
    with (STATE_DIR/'edit.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        with db() as c:
            if request.method=='POST':
                ident=request.form.get('id',''); row=c.execute('SELECT path FROM trash WHERE id=?',(ident,)).fetchone()
                if not row or not re.fullmatch('[0-9a-f]{40}',ident): abort(404)
                src=ROOT/'.pfb-trash'/ident
                if src.parent.is_symlink() or src.is_symlink(): abort(403)
                try:
                    if request.form.get('op')=='restore':
                        rel=Path(row[0]); dest=resolve('' if str(rel.parent)=='.' else str(rel.parent))/rel.name
                        if dest.exists() or dest.is_symlink(): abort(409,'原位置已有同名文件')
                        os.rename(src,dest)
                    elif request.form.get('op')=='purge':
                        if src.is_dir(): shutil.rmtree(src)
                        else: src.unlink()
                    else: abort(400)
                except OSError: abort(403,'恢复或删除失败')
                c.execute('DELETE FROM trash WHERE id=?',(ident,)); return redirect(url_for('trash_page'))
            rows=c.execute('SELECT id,path,created FROM trash ORDER BY created DESC').fetchall()
    return page('回收站','<table><tr><th>项目</th><th>删除时间</th><th>操作</th></tr>{% for id,path,created in rows %}<tr><td>{{path}}</td><td>{{created}}</td><td><form method="post">'+TOKEN+'<input type="hidden" name="id" value="{{id}}"><button name="op" value="restore">恢复</button> <button name="op" value="purge" class="danger" onclick="return confirm(\'永久删除，无法恢复？\')">永久删除</button></form></td></tr>{% else %}<tr><td colspan="3">回收站为空</td></tr>{% endfor %}</table>',rows=[(i,p,datetime.fromtimestamp(t).isoformat(sep=" ",timespec="minutes")) for i,p,t in rows])
