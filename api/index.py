import os, re, hmac, hashlib, secrets
from datetime import datetime, timezone
from urllib.parse import urlsplit
from pymongo import MongoClient, ASCENDING
from bson import ObjectId
from starlette.applications import Starlette
from starlette.responses import JSONResponse, HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Route

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

URI=os.getenv('MONGODB_URI','')
DB_NAME=os.getenv('MONGODB_DB','api_hub')
ADMIN_USER=os.getenv('ADMIN_USERNAME','')
ADMIN_PASS=os.getenv('ADMIN_PASSWORD','')
SESSION_SECRET=os.getenv('SESSION_SECRET') or secrets.token_urlsafe(48)
COOKIE_SECURE=os.getenv('COOKIE_SECURE','true').lower() == 'true'
_client=None
_database=None

def db():
    global _client, _database
    if _database is None:
        if not URI:
            raise RuntimeError('MONGODB_URI is not configured')
        _client=MongoClient(URI, serverSelectionTimeoutMS=10000)
        _client.admin.command('ping')
        _database=_client[DB_NAME]
        _database.apis.create_index([('path', ASCENDING)], unique=True)
        _database.api_keys.create_index([('key_hash', ASCENDING)], unique=True)
    return _database

def err(message, status=400): return JSONResponse({'error': message}, status_code=status)
def is_admin(request): return bool(request.session.get('admin'))
def now(): return datetime.now(timezone.utc)
def digest(value): return hashlib.sha256(value.encode()).hexdigest()

LOGIN_HTML = r'''<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>API Hub Login</title><style>
body{margin:0;background:#0b1020;color:#e8ecf7;font:16px system-ui;display:grid;place-items:center;min-height:100vh}form{width:min(380px,85vw);background:#151d32;padding:28px;border-radius:16px;border:1px solid #34415c}input,button{box-sizing:border-box;width:100%;padding:13px;margin:8px 0;border-radius:9px;border:1px solid #43516e;background:#0d1528;color:white}button{background:#7892ff;color:#081126;font-weight:bold;border:0}#error{color:#ff9b9b}</style></head><body><form id="login"><h1>API Hub</h1><p>Admin login</p><input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required><button>Login</button><div id="error"></div></form><script>document.getElementById('login').onsubmit=async e=>{e.preventDefault();let f=e.target;let r=await fetch('/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(Object.fromEntries(new FormData(f)))});let d=await r.json();if(r.ok)location.href='/admin/dashboard';else document.getElementById('error').textContent=d.error||'Login failed'}</script></body></html>'''

DASH_HTML = r'''<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>API Hub</title><style>
*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#e8ecf7;font:14px system-ui}header{padding:18px 5%;background:#151d32;display:flex;justify-content:space-between}main{max-width:1050px;margin:25px auto;padding:0 16px}.cards,.forms{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:16px}section{background:#151d32;border:1px solid #34415c;padding:17px;border-radius:13px}h2{font-size:18px;margin-top:0}input{width:100%;padding:11px;margin:6px 0 12px;background:#0d1528;border:1px solid #43516e;color:white;border-radius:8px}button{padding:9px 12px;background:#7892ff;color:#081126;border:0;border-radius:8px;font-weight:bold;cursor:pointer}button.alt{background:#33415e;color:white}button.red{background:#713b4b;color:white}table{width:100%;border-collapse:collapse;min-width:520px}td,th{text-align:left;padding:10px;border-bottom:1px solid #34415c}th{color:#aebbd2}.scroll{overflow:auto}.notice{color:#9af0c3;min-height:25px}.key{word-break:break-all;background:#0d1528;padding:10px;margin-top:10px}@media(max-width:600px){header{padding:15px}}</style></head><body>
<header><b>API Hub Admin</b><button class="alt" onclick="logout()">Logout</button></header><main><div id="msg" class="notice"></div>
<div class="cards"><section>Total APIs<h2 id="ta">—</h2></section><section>Active APIs<h2 id="aa">—</h2></section><section>Active Keys<h2 id="ak">—</h2></section><section>Logged requests<h2 id="tr">—</h2></section></div>
<div class="forms"><section><h2>Add API record</h2><form id="af"><label>Name</label><input name="name" required maxlength="80"><label>Path (e.g. /weather)</label><input name="path" required><label>Source URL (HTTPS)</label><input name="source_url" type="url" required><button>Save API</button></form></section>
<section><h2>Create API key</h2><form id="kf"><label>Key label</label><input name="label" placeholder="My app"><button>Create key</button></form><div id="newkey" class="key" hidden></div></section></div>
<section><h2>API Manager</h2><div class="scroll"><table><thead><tr><th>Name</th><th>Path</th><th>Status</th><th>Actions</th></tr></thead><tbody id="apis"></tbody></table></div></section><br>
<section><h2>API Keys</h2><div class="scroll"><table><thead><tr><th>Label</th><th>Created</th><th>Status</th><th>Action</th></tr></thead><tbody id="keys"></tbody></table></div></section></main>
<script>
const el=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function req(url,opts={}){let r=await fetch(url,{...opts,headers:{'Content-Type':'application/json'}});let d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}function msg(s){el('msg').textContent=s}
async function load(){try{let [s,a,k]=await Promise.all([req('/admin/api/stats'),req('/admin/api/list'),req('/admin/keys/list')]);el('ta').textContent=s.total_apis;el('aa').textContent=s.active_apis;el('ak').textContent=s.api_keys;el('tr').textContent=s.total_requests;
el('apis').innerHTML=a.apis.map(x=>`<tr><td>${esc(x.name)}</td><td>${esc(x.path)}</td><td>${x.enabled?'Active':'Disabled'}</td><td><button class="alt" onclick="toggleApi('${x.id}')">${x.enabled?'Disable':'Enable'}</button> <button class="red" onclick="delApi('${x.id}')">Delete</button></td></tr>`).join('')||'<tr><td colspan="4">No APIs yet</td></tr>';
el('keys').innerHTML=k.keys.map(x=>`<tr><td>${esc(x.label)}</td><td>${esc(x.created_at)}</td><td>${x.active?'Active':'Revoked'}</td><td>${x.active?`<button class="red" onclick="revoke('${x.id}')">Revoke</button>`:'—'}</td></tr>`).join('')||'<tr><td colspan="4">No keys yet</td></tr>'}catch(e){msg(e.message)}}
el('af').onsubmit=async e=>{e.preventDefault();try{await req('/admin/api/create',{method:'POST',body:JSON.stringify(Object.fromEntries(new FormData(e.target)))});e.target.reset();msg('API saved');load()}catch(x){msg(x.message)}};
el('kf').onsubmit=async e=>{e.preventDefault();try{let d=await req('/admin/keys/create',{method:'POST',body:JSON.stringify(Object.fromEntries(new FormData(e.target)))});el('newkey').hidden=false;el('newkey').textContent='Copy now; shown only once: '+d.key;e.target.reset();msg('Key created');load()}catch(x){msg(x.message)}};
async function toggleApi(id){try{await req('/admin/api/toggle/'+id,{method:'POST'});load()}catch(e){msg(e.message)}}async function delApi(id){if(confirm('Delete this API?'))try{await req('/admin/api/delete/'+id,{method:'POST'});load()}catch(e){msg(e.message)}}async function revoke(id){if(confirm('Revoke this key?'))try{await req('/admin/keys/revoke/'+id,{method:'POST'});load()}catch(e){msg(e.message)}}async function logout(){await req('/admin/logout',{method:'POST'});location='/admin'}load();
</script></body></html>'''

async def home(r): return JSONResponse({'name':'API Hub','status':'online'})
async def health(r):
    try: db().command('ping'); return JSONResponse({'status':'healthy','database':'connected'})
    except Exception: return err('Database unavailable',503)
async def admin_page(r): return RedirectResponse('/admin/dashboard',303) if is_admin(r) else HTMLResponse(LOGIN_HTML)
async def dashboard(r): return HTMLResponse(DASH_HTML) if is_admin(r) else RedirectResponse('/admin',303)
async def login(r):
    if not ADMIN_USER or not ADMIN_PASS: return err('Admin credentials are not configured',503)
    try: data=await r.json()
    except Exception: return err('Invalid JSON')
    u,p=str(data.get('username','')),str(data.get('password',''))
    if not(hmac.compare_digest(u,ADMIN_USER) and hmac.compare_digest(p,ADMIN_PASS)): return err('Invalid credentials',401)
    r.session.clear();r.session['admin']=True
    return JSONResponse({'status':'success'})
async def logout(r): r.session.clear(); return JSONResponse({'status':'success'})
async def stats(r):
    if not is_admin(r): return err('Login required',401)
    d=db(); return JSONResponse({'total_apis':d.apis.count_documents({}),'active_apis':d.apis.count_documents({'enabled':True}),'api_keys':d.api_keys.count_documents({'active':True}),'total_requests':d.api_logs.count_documents({})})
async def api_list(r):
    if not is_admin(r): return err('Login required',401)
    rows=[]
    for x in db().apis.find().sort('created_at',-1).limit(200): rows.append({'id':str(x['_id']),'name':x.get('name',''),'path':x.get('path',''),'enabled':bool(x.get('enabled'))})
    return JSONResponse({'apis':rows})
async def api_create(r):
    if not is_admin(r): return err('Login required',401)
    try: data=await r.json()
    except Exception: return err('Invalid JSON')
    name=str(data.get('name','')).strip(); path=str(data.get('path','')).strip(); source=str(data.get('source_url','')).strip()
    if not name or len(name)>80: return err('Name must be 1-80 characters')
    if not re.fullmatch(r'/[A-Za-z0-9_-]{2,50}',path): return err('Invalid path format')
    try:
        parsed=urlsplit(source)
        if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password: raise ValueError()
        if parsed.hostname.lower() in {'localhost','metadata.google.internal'} or parsed.hostname.endswith('.local'): raise ValueError()
    except Exception: return err('Source must be a valid HTTPS URL')
    c=db().apis
    if c.find_one({'path':path}): return err('Path already exists',409)
    c.insert_one({'name':name,'path':path,'source_url':source,'enabled':True,'created_at':now()})
    return JSONResponse({'status':'success'})
async def api_toggle(r):
    if not is_admin(r): return err('Login required',401)
    try: oid=ObjectId(r.path_params['item_id'])
    except Exception: return err('Invalid ID')
    c=db().apis; item=c.find_one({'_id':oid})
    if not item: return err('API not found',404)
    enabled=not bool(item.get('enabled')); c.update_one({'_id':oid},{'$set':{'enabled':enabled}})
    return JSONResponse({'status':'success','enabled':enabled})
async def api_delete(r):
    if not is_admin(r): return err('Login required',401)
    try: oid=ObjectId(r.path_params['item_id'])
    except Exception: return err('Invalid ID')
    if not db().apis.delete_one({'_id':oid}).deleted_count: return err('API not found',404)
    return JSONResponse({'status':'success'})
async def keys_list(r):
    if not is_admin(r): return err('Login required',401)
    rows=[]
    for x in db().api_keys.find().sort('created_at',-1).limit(200):
        t=x.get('created_at'); rows.append({'id':str(x['_id']),'label':x.get('label','API Key'),'active':bool(x.get('active')),'created_at':t.isoformat() if hasattr(t,'isoformat') else ''})
    return JSONResponse({'keys':rows})
async def keys_create(r):
    if not is_admin(r): return err('Login required',401)
    try: data=await r.json()
    except Exception: return err('Invalid JSON')
    label=str(data.get('label','API Key')).strip()[:60] or 'API Key'; raw='ah_'+secrets.token_urlsafe(32)
    db().api_keys.insert_one({'label':label,'key_hash':digest(raw),'active':True,'created_at':now()})
    return JSONResponse({'status':'success','key':raw,'message':'Copy this key now; it will not be shown again'})
async def keys_revoke(r):
    if not is_admin(r): return err('Login required',401)
    try: oid=ObjectId(r.path_params['key_id'])
    except Exception: return err('Invalid ID')
    if not db().api_keys.update_one({'_id':oid},{'$set':{'active':False}}).matched_count: return err('Key not found',404)
    return JSONResponse({'status':'success'})

routes=[Route('/',home),Route('/health',health),Route('/admin',admin_page),Route('/admin/dashboard',dashboard),Route('/admin/login',login,methods=['POST']),Route('/admin/logout',logout,methods=['POST']),Route('/admin/api/stats',stats),Route('/admin/api/list',api_list),Route('/admin/api/create',api_create,methods=['POST']),Route('/admin/api/toggle/{item_id}',api_toggle,methods=['POST']),Route('/admin/api/delete/{item_id}',api_delete,methods=['POST']),Route('/admin/keys/list',keys_list),Route('/admin/keys/create',keys_create,methods=['POST']),Route('/admin/keys/revoke/{key_id}',keys_revoke,methods=['POST'])]
app=Starlette(debug=False,routes=routes)
app.add_middleware(SessionMiddleware,secret_key=SESSION_SECRET,https_only=COOKIE_SECURE,same_site='lax')
