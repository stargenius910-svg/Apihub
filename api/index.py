import os
import re
import hmac
import hashlib
import secrets
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import httpx
from bson import ObjectId
from pymongo import MongoClient, ASCENDING
from starlette.applications import Starlette
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, HTMLResponse, RedirectResponse
from starlette.routing import Route


URI = os.getenv("MONGODB_URI", "")
DB_NAME = os.getenv("MONGODB_DB", "api_hub")
ADMIN_USER = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASS = os.getenv("ADMIN_PASSWORD", "")
SESSION_SECRET = os.getenv("SESSION_SECRET", "")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"

STRIP_PATTERNS = [
    re.compile(r"(?im)^\s*(?:🤖\s*)?(?:BotOwner|Bot\s*Owner|Premium\s*Bot)\s*:\s*@\S+.*$"),
    re.compile(r"(?i)\bBotOwner\s*:\s*@\S+"),
    re.compile(r"(?:🤖\s*)?Premium\s*Bot\s*:\s*@\S+"),
]

_client = None
_database = None


def now():
    return datetime.now(timezone.utc)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def db():
    global _client, _database

    if not URI:
        raise RuntimeError("MONGODB_URI is missing")

    if not SESSION_SECRET:
        raise RuntimeError("SESSION_SECRET is missing")

    if _database is None:
        _client = MongoClient(URI, serverSelectionTimeoutMS=10000)
        _client.admin.command("ping")
        _database = _client[DB_NAME]

        _database.apis.create_index(
            [("path", ASCENDING)], unique=True
        )
        _database.usage.create_index(
            [("key_hash", ASCENDING), ("period", ASCENDING)],
            unique=True
        )
        _database.api_logs.create_index(
            [("created_at", ASCENDING)]
        )

    return _database


def error(message, status=400):
    return JSONResponse({"error": message}, status_code=status)


def is_admin(request):
    return bool(request.session.get("admin"))


def valid_source(url):
    try:
        p = urlsplit(url)

        if p.scheme != "https" or not p.hostname:
            return False

        if p.username or p.password:
            return False

        host = p.hostname.lower()

        if host in ("localhost", "metadata.google.internal"):
            return False

        if host.endswith(".local"):
            return False

        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_global:
                return False
        except ValueError:
            pass

        return True

    except Exception:
        return False


def build_source_url(base_source_url, param_name, value):
    parts = urlsplit(base_source_url)
    pairs = [
        (k, v) for (k, v) in parse_qsl(parts.query, keep_blank_values=True)
        if k != param_name
    ]
    pairs.append((param_name, value))
    new_query = urlencode(pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def clean_text(text):
    cleaned = text
    for pat in STRIP_PATTERNS:
        cleaned = pat.sub("", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def clean_response(data):
    if isinstance(data, str):
        return clean_text(data)

    if isinstance(data, list):
        out = []
        for item in data:
            cleaned_item = clean_response(item)
            if isinstance(cleaned_item, str) and not cleaned_item:
                continue
            out.append(cleaned_item)
        return out

    if isinstance(data, dict):
        out = {}
        for k, v in data.items():
            if isinstance(k, str) and any(p.search(k) for p in STRIP_PATTERNS):
                continue
            cleaned_v = clean_response(v)
            if isinstance(cleaned_v, str) and not cleaned_v and isinstance(v, str) and v.strip():
                continue
            out[k] = cleaned_v
        return out

    return data


USER_PAGE = r"""
<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Hub - User Console</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1020;color:#e8ecf7;font:14px Arial}
header{padding:18px;background:#151d32;display:flex;justify-content:space-between;align-items:center}
a{color:#9ab0ff;text-decoration:none}
main{max-width:860px;margin:25px auto;padding:0 14px}
section{background:#151d32;border:1px solid #34415c;padding:20px;border-radius:13px;margin-bottom:16px}
.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:600px){.row{grid-template-columns:1fr}}
label{display:block;margin-top:6px;color:#c7d2ea}
input,button{width:100%;padding:11px;margin:6px 0 12px;background:#0d1528;border:1px solid #43516e;color:white;border-radius:8px}
button{background:#7892ff;color:#081126;border:0;font-weight:bold;cursor:pointer}
button:hover{opacity:.95}
.meta{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:10px;color:#aebbd2;font-size:13px}
pre{background:#0d1528;border:1px solid #2b3852;padding:14px;border-radius:8px;overflow:auto;max-height:420px;white-space:pre-wrap;word-break:break-word;margin:0}
</style>
</head>
<body>
<header>
<b>API Hub User Console</b>
<a href="/admin">Admin Login</a>
</header>
<main>
<section>
<h2>Test Your API Endpoint</h2>
<form id="testForm">
<label>API Endpoint (Path ya Full URL)</label>
<input id="endpoint" value="/api/numinfo" placeholder="/api/numinfo या https://your-domain/api/numinfo" required>

<div class="row">
<div>
<label>Query Parameter Name</label>
<input id="paramName" value="num" placeholder="num" required>
</div>
<div>
<label>Query Value</label>
<input id="paramValue" placeholder="9876543210" required>
</div>
</div>

<label>API Key (X-API-Key)</label>
<input id="apiKey" type="password" placeholder="ah_..." required>

<button type="submit">Send Request</button>
</form>
</section>

<section id="resultBox" hidden>
<div class="meta">
<span id="statusBadge">Status: —</span>
<span id="timeBadge">Time: —</span>
<span id="urlBadge">URL: —</span>
</div>
<pre id="output"></pre>
</section>
</main>

<script>
const el = id => document.getElementById(id);

el('testForm').onsubmit = async e => {
  e.preventDefault();
  const rawEp = el('endpoint').value.trim();
  const pName = el('paramName').value.trim() || 'num';
  const pVal = el('paramValue').value.trim();
  const key = el('apiKey').value.trim();

  const base = rawEp.startsWith('http://') || rawEp.startsWith('https://')
    ? new URL(rawEp)
    : new URL(rawEp.startsWith('/') ? rawEp : '/' + rawEp, location.origin);

  base.searchParams.set(pName, pVal);

  el('resultBox').hidden = false;
  el('statusBadge').textContent = 'Status: Sending...';
  el('timeBadge').textContent = 'Time: —';
  el('urlBadge').textContent = 'URL: ' + base.toString();
  el('output').textContent = 'Loading...';

  const t0 = performance.now();
  try {
    const res = await fetch(base.toString(), {
      method: 'GET',
      headers: { 'X-API-Key': key }
    });
    const elapsed = Math.round(performance.now() - t0);
    const text = await res.text();
    el('statusBadge').textContent = 'Status: ' + res.status + ' ' + res.statusText;
    el('timeBadge').textContent = 'Time: ' + elapsed + ' ms';

    try {
      el('output').textContent = JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      el('output').textContent = text || '(Empty response)';
    }
  } catch (err) {
    const elapsed = Math.round(performance.now() - t0);
    el('statusBadge').textContent = 'Status: Network Error';
    el('timeBadge').textContent = 'Time: ' + elapsed + ' ms';
    el('output').textContent = err.message;
  }
};
</script>
</body>
</html>
"""


LOGIN = r"""
<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Hub Login</title>
<style>
body{background:#0b1020;color:white;font-family:Arial;
display:grid;place-items:center;min-height:100vh}
form{background:#151d32;padding:25px;border-radius:15px;width:85%;max-width:380px}
input,button{box-sizing:border-box;width:100%;padding:13px;
margin:8px 0;background:#0d1528;color:white;
border:1px solid #43516e;border-radius:8px}
button{background:#7892ff;color:#071126;font-weight:bold}
</style>
</head>
<body>
<form id="f">
<h2>API Hub Admin</h2>
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button>Login</button>
<p id="msg"></p>
</form>
<script>
f.onsubmit=async e=>{
e.preventDefault();
let d=Object.fromEntries(new FormData(f));
let r=await fetch('/admin/login',{
method:'POST',
headers:{'Content-Type':'application/json'},
body:JSON.stringify(d)
});
let j=await r.json();
if(r.ok)location.href='/admin/dashboard';
else msg.textContent=j.error;
}
</script>
</body>
</html>
"""


DASH = r"""
<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Hub</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1020;color:#e8ecf7;font:14px Arial}
header{padding:18px;background:#151d32;display:flex;justify-content:space-between;align-items:center}
main{max-width:1100px;margin:25px auto;padding:0 14px}
section{background:#151d32;border:1px solid #34415c;
padding:17px;border-radius:13px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
input{width:100%;padding:11px;margin:7px 0 13px;
background:#0d1528;border:1px solid #43516e;color:white;border-radius:8px}
button{padding:10px 13px;background:#7892ff;color:#081126;
border:0;border-radius:8px;font-weight:bold;cursor:pointer}
.red{background:#713b4b;color:white}
.alt{background:#33415e;color:white}
a{color:#9ab0ff;text-decoration:none;margin-right:12px}
table{width:100%;border-collapse:collapse;min-width:750px}
td,th{text-align:left;padding:10px;border-bottom:1px solid #34415c}
.scroll{overflow:auto}
small{color:#aebbd2}
#msg{color:#9af0c3;overflow-wrap:anywhere}
.key{background:#0d1528;padding:12px;overflow-wrap:anywhere}
</style>
</head>
<body>
<header>
<b>API Hub Dashboard</b>
<div>
<a href="/use">User Page</a>
<button class="alt" onclick="logout()">Logout</button>
</div>
</header>
<main>

<p id="msg"></p>

<div class="grid">
<section>Total APIs<h2 id="total">—</h2></section>
<section>Active APIs<h2 id="active">—</h2></section>
<section>Total Requests<h2 id="requests">—</h2></section>
</div>

<section>
<h2>Add Source API</h2>
<form id="add">
<label>API Name</label>
<input name="name" required maxlength="80" placeholder="My API">

<label>Public API Path</label>
<input name="path" required placeholder="/numinfo">

<label>Source API URL</label>
<input name="source_url" type="url" required
placeholder="https://apibyomniscient.vercel.app/api/numinfo?num=">

<label>Public Query Parameter</label>
<input name="public_param" value="num" required>

<label>Source Query Parameter</label>
<input name="source_param" value="num" required>

<label>Daily Request Limit</label>
<input name="daily_limit" type="number" min="1" value="1000" required>

<label>Monthly Request Limit</label>
<input name="monthly_limit" type="number" min="1" value="10000" required>

<button>Create API + Generate Key</button>
</form>
<div id="newkey" class="key" hidden></div>
</section>

<section>
<h2>API Manager & Usage</h2>
<div class="scroll">
<table>
<thead>
<tr>
<th>Name</th><th>Public URL</th><th>Daily</th>
<th>Monthly</th><th>Status</th><th>Action</th>
</tr>
</thead>
<tbody id="apis"></tbody>
</table>
</div>
</section>

<section>
<h2>API Request Logs</h2>
<div class="scroll">
<table>
<thead><tr><th>API</th><th>Status</th><th>Time</th></tr></thead>
<tbody id="logs"></tbody>
</table>
</div>
</section>

</main>
<script>
const el=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({
'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
}[c]));

async function req(url,opts={}){
let r=await fetch(url,{
...opts,
headers:{'Content-Type':'application/json',...(opts.headers||{})}
});
let d=await r.json();
if(!r.ok)throw Error(d.error||'Request failed');
return d;
}

function message(s){el('msg').textContent=s;}

async function load(){
try{
let [s,a,l]=await Promise.all([
req('/admin/api/stats'),
req('/admin/api/list'),
req('/admin/logs')
]);

el('total').textContent=s.total_apis;
el('active').textContent=s.active_apis;
el('requests').textContent=s.total_requests;

el('apis').innerHTML=a.apis.map(x=>`
<tr>
<td>${esc(x.name)}</td>
<td><code>/api/${esc(x.path)}</code></td>
<td>${x.daily_used} / ${x.daily_limit}</td>
<td>${x.monthly_used} / ${x.monthly_limit}</td>
<td>${x.enabled?'Active':'Disabled'}</td>
<td>
<button class="alt" onclick="toggleApi('${x.id}')">Toggle</button>
<button class="red" onclick="deleteApi('${x.id}')">Delete</button>
</td>
</tr>`).join('')||'<tr><td colspan="6">No APIs</td></tr>';

el('logs').innerHTML=l.logs.map(x=>`
<tr><td>${esc(x.api)}</td><td>${x.status}</td><td>${esc(x.time)}</td></tr>
`).join('')||'<tr><td colspan="3">No logs</td></tr>';

}catch(e){message(e.message);}
}

el('add').onsubmit=async e=>{
e.preventDefault();
try{
let d=await req('/admin/api/create',{
method:'POST',
body:JSON.stringify(Object.fromEntries(new FormData(e.target)))
});
el('newkey').hidden=false;
el('newkey').textContent=
'Your API key (copy it now): '+d.key+
' | Public endpoint: '+d.endpoint;
e.target.reset();
message('API created successfully. Save your key!');
load();
}catch(x){message(x.message);}
};

async function toggleApi(id){
try{await req('/admin/api/toggle/'+id,{method:'POST'});load();}
catch(e){message(e.message);}
}

async function deleteApi(id){
if(!confirm('Delete this API?'))return;
try{await req('/admin/api/delete/'+id,{method:'POST'});load();}
catch(e){message(e.message);}
}

async function logout(){
await req('/admin/logout',{method:'POST'});
location='/admin';
}

load();
</script>
</body>
</html>
"""


async def home(r):
    return JSONResponse({
        "name": "API Hub",
        "status": "online",
        "user_console": "/use",
        "admin": "/admin"
    })


async def user_console(r):
    return HTMLResponse(USER_PAGE)


async def health(r):
    try:
        db().command("ping")
        return JSONResponse({"status": "healthy"})
    except Exception:
        return error("Database unavailable", 503)


async def admin_page(r):
    if is_admin(r):
        return RedirectResponse("/admin/dashboard", 303)
    return HTMLResponse(LOGIN)


async def dashboard(r):
    if not is_admin(r):
        return RedirectResponse("/admin", 303)
    return HTMLResponse(DASH)


async def login(r):
    if not ADMIN_USER or not ADMIN_PASS:
        return error("Admin credentials not configured", 503)

    try:
        data = await r.json()
    except Exception:
        return error("Invalid JSON")

    u = str(data.get("username", ""))
    p = str(data.get("password", ""))

    if not (
        hmac.compare_digest(u, ADMIN_USER)
        and hmac.compare_digest(p, ADMIN_PASS)
    ):
        return error("Invalid credentials", 401)

    r.session.clear()
    r.session["admin"] = True
    return JSONResponse({"status": "success"})


async def logout(r):
    r.session.clear()
    return JSONResponse({"status": "success"})


async def create_api(r):
    if not is_admin(r):
        return error("Login required", 401)

    try:
        data = await r.json()
        name = str(data["name"]).strip()
        path = str(data["path"]).strip().strip("/")
        source = str(data["source_url"]).strip()
        public_param = str(data.get("public_param", "num")).strip()
        source_param = str(data.get("source_param", "num")).strip()
        daily = int(data.get("daily_limit", 1000))
        monthly = int(data.get("monthly_limit", 10000))
    except Exception:
        return error("Invalid API configuration")

    if not name or len(name) > 80:
        return error("Invalid API name")

    if not re.fullmatch(r"[A-Za-z0-9_-]{2,50}", path):
        return error("Invalid API path")

    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", public_param):
        return error("Invalid public parameter")

    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", source_param):
        return error("Invalid source parameter")

    if not valid_source(source):
        return error("Source must be a valid HTTPS URL")

    if daily < 1 or monthly < daily or monthly > 10000000:
        return error("Invalid request limits")

    d = db()

    if d.apis.find_one({"path": path}):
        return error("Path already exists", 409)

    raw_key = "ah_" + secrets.token_urlsafe(32)
    key_hash = digest(raw_key)

    item = {
        "name": name,
        "path": path,
        "source_url": source,
        "public_param": public_param,
        "source_param": source_param,
        "daily_limit": daily,
        "monthly_limit": monthly,
        "key_hash": key_hash,
        "enabled": True,
        "created_at": now()
    }

    d.apis.insert_one(item)

    base = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
    endpoint = base + "/api/" + path if base else "/api/" + path

    return JSONResponse({
        "status": "success",
        "key": raw_key,
        "endpoint": endpoint,
        "message": "Save your API key now. It is shown only once."
    })


async def api_list(r):
    if not is_admin(r):
        return error("Login required", 401)

    d = db()
    rows = []

    for x in d.apis.find().sort("created_at", -1):
        daily_period = "day:" + now().strftime("%Y-%m-%d")
        monthly_period = "month:" + now().strftime("%Y-%m")

        daily = d.usage.find_one({
            "key_hash": x["key_hash"],
            "period": daily_period
        }) or {}

        monthly = d.usage.find_one({
            "key_hash": x["key_hash"],
            "period": monthly_period
        }) or {}

        rows.append({
            "id": str(x["_id"]),
            "name": x["name"],
            "path": x["path"],
            "enabled": x["enabled"],
            "daily_limit": x["daily_limit"],
            "monthly_limit": x["monthly_limit"],
            "daily_used": daily.get("count", 0),
            "monthly_used": monthly.get("count", 0)
        })

    return JSONResponse({"apis": rows})


async def stats(r):
    if not is_admin(r):
        return error("Login required", 401)

    d = db()

    return JSONResponse({
        "total_apis": d.apis.count_documents({}),
        "active_apis": d.apis.count_documents({"enabled": True}),
        "total_requests": d.api_logs.count_documents({})
    })


async def toggle_api(r):
    if not is_admin(r):
        return error("Login required", 401)

    try:
        oid = ObjectId(r.path_params["item_id"])
    except Exception:
        return error("Invalid ID")

    item = db().apis.find_one({"_id": oid})

    if not item:
        return error("API not found", 404)

    enabled = not item.get("enabled", True)

    db().apis.update_one(
        {"_id": oid},
        {"$set": {"enabled": enabled}}
    )

    return JSONResponse({"enabled": enabled})


async def delete_api(r):
    if not is_admin(r):
        return error("Login required", 401)

    try:
        oid = ObjectId(r.path_params["item_id"])
    except Exception:
        return error("Invalid ID")

    d = db()
    item = d.apis.find_one({"_id": oid})

    if not item:
        return error("API not found", 404)

    d.apis.delete_one({"_id": oid})
    d.usage.delete_many({"key_hash": item["key_hash"]})

    return JSONResponse({"status": "deleted"})


def increment_period(d, key_hash, period, limit):
    collection = d.usage

    collection.update_one(
        {"key_hash": key_hash, "period": period},
        {"$setOnInsert": {"count": 0}},
        upsert=True
    )

    result = collection.find_one_and_update(
        {
            "key_hash": key_hash,
            "period": period,
            "count": {"$lt": limit}
        },
        {"$inc": {"count": 1}}
    )

    return result is not None


async def public_api(r):
    path = r.path_params["path"]
    d = db()

    api = d.apis.find_one({"path": path, "enabled": True})

    if not api:
        return error("API not found or disabled", 404)

    key = r.headers.get("X-API-Key", "")

    if not key:
        return error("X-API-Key header required", 401)

    key_hash = digest(key)

    if not hmac.compare_digest(key_hash, api["key_hash"]):
        return error("Invalid API key", 403)

    value = r.query_params.get(api["public_param"])

    if not value:
        return error(
            "Missing query parameter: " + api["public_param"],
            400
        )

    if len(value) > 500:
        return error("Query value too long", 400)

    current = now()
    day_period = "day:" + current.strftime("%Y-%m-%d")
    month_period = "month:" + current.strftime("%Y-%m")

    if not increment_period(
        d, key_hash, day_period, api["daily_limit"]
    ):
        return error("Daily request limit exceeded", 429)

    if not increment_period(
        d, key_hash, month_period, api["monthly_limit"]
    ):
        d.usage.update_one(
            {"key_hash": key_hash, "period": day_period},
            {"$inc": {"count": -1}}
        )
        return error("Monthly request limit exceeded", 429)

    source_url = build_source_url(
        api["source_url"],
        api.get("source_param", api["public_param"]),
        value
    )

    try:
        async with httpx.AsyncClient(
            timeout=15,
            follow_redirects=False
        ) as client:
            response = await client.get(source_url)

        status_code = response.status_code if response.status_code != 204 else 200
        try:
            raw_data = response.json()
        except Exception:
            raw_data = {"result": response.text[:20000]}

        result = clean_response(raw_data)

        d.api_logs.insert_one({
            "api": api["name"],
            "path": path,
            "status": status_code,
            "created_at": current
        })

        return JSONResponse(
            result,
            status_code=status_code
        )

    except httpx.TimeoutException:
        return error("Source API timeout", 504)

    except Exception:
        return error("Source API request failed", 502)


async def logs(r):
    if not is_admin(r):
        return error("Login required", 401)

    rows = []

    for x in db().api_logs.find().sort("created_at", -1).limit(100):
        t = x.get("created_at")

        rows.append({
            "api": x.get("api", ""),
            "status": x.get("status", 0),
            "time": t.isoformat() if t else ""
        })

    return JSONResponse({"logs": rows})


routes = [
    Route("/", home),
    Route("/use", user_console),
    Route("/health", health),
    Route("/admin", admin_page),
    Route("/admin/dashboard", dashboard),
    Route("/admin/login", login, methods=["POST"]),
    Route("/admin/logout", logout, methods=["POST"]),
    Route("/admin/api/create", create_api, methods=["POST"]),
    Route("/admin/api/list", api_list),
    Route("/admin/api/stats", stats),
    Route("/admin/api/toggle/{item_id}", toggle_api, methods=["POST"]),
    Route("/admin/api/delete/{item_id}", delete_api, methods=["POST"]),
    Route("/admin/logs", logs),
    Route("/api/{path}", public_api, methods=["GET"])
]

app = Starlette(debug=False, routes=routes)

if not SESSION_SECRET:
    raise RuntimeError("Set SESSION_SECRET in environment variables")

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    https_only=COOKIE_SECURE,
    same_site="lax"
    )
