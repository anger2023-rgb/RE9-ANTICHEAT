"""RE9INE v0.6: consented test on one organizer-owned iPhone."""
import os, json, time, hmac, hashlib, secrets, re
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import parse_qsl
from contextlib import asynccontextmanager
from fastapi import FastAPI, Header, HTTPException, Depends, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
import mdm
ROOT=Path(__file__).parent
TOKEN=os.getenv('BOT_TOKEN','')
ADMIN_IDS={int(x.strip()) for x in os.getenv('ADMIN_IDS','').split(',') if x.strip()}
def validate_init(raw, token, now=None):
    if not raw or len(raw)>16000 or not token: raise ValueError('invalid init data')
    pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True, max_num_fields=40)
    data = dict(pairs)
    if len(data)!=len(pairs): raise ValueError('duplicate fields')
    received = data.pop('hash','')
    check = '\n'.join(f'{k}={v}' for k,v in sorted(data.items()))
    secret = hmac.new(b'WebAppData', token.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(received,expected): raise ValueError('bad signature')
    age = (time.time() if now is None else now)-int(data['auth_date'])
    if not -30<=age<=3600: raise ValueError('expired')
    uid = json.loads(data['user'])['id']
    if type(uid) is not int or uid<=0: raise ValueError('bad user')
    return uid

async def user(x_telegram_init_data: str = Header(default='')):
    try: return validate_init(x_telegram_init_data,TOKEN)
    except (ValueError, KeyError, TypeError, OverflowError): raise HTTPException(401,'Откройте приложение через Telegram или перезапустите его.')

async def admin(uid: int = Depends(user)):
    if uid not in ADMIN_IDS: raise HTTPException(403,'Нет доступа')
    return uid


@asynccontextmanager
async def lifespan(app):
    import asyncpg
    if not TOKEN: raise RuntimeError('Set BOT_TOKEN')
    app.state.pool=await asyncpg.create_pool(os.environ['DATABASE_URL'],min_size=1,max_size=5)
    try:
        await app.state.pool.execute("""CREATE TABLE IF NOT EXISTS mdm_checks_v06(
        code text PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now(),
        status text NOT NULL DEFAULT 'pending', app_count int NOT NULL DEFAULT 0,
        matches text[] NOT NULL DEFAULT '{}', last_poll timestamptz)""")
        yield
    finally: await app.state.pool.close()
app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
@app.middleware('http')
async def headers(request:Request,call_next):
    response=await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['X-Content-Type-Options']='nosniff'
    return response
@app.get('/')
async def index(): return FileResponse(ROOT/'index.html')
@app.get('/health')
async def health(): return {'ok':True,'version':'0.6-test'}
@app.get('/api/me')
async def me(uid:int=Depends(user)):
    is_admin=uid in ADMIN_IDS
    try: mdm.configuration(); configured=True
    except mdm.MDMError: configured=False
    return {'admin':is_admin,'telegram_id':uid,'configured':configured and is_admin,
      'enrollment_url':mdm.enrollment_url() if is_admin else ''}
class Consent(BaseModel): consent:bool
class Lookup(BaseModel): code:str

def code_ok(code):
    if not re.fullmatch(r'[0-9a-f]{32}',code): raise HTTPException(400,'Неверный код')
    return code
async def row_for(pool,code):
    row=await pool.fetchrow('SELECT * FROM mdm_checks_v06 WHERE code=$1',code_ok(code))
    if not row: raise HTTPException(404,'Проверка не найдена')
    return row

def report(row):
    d=dict(row);d.pop('last_poll',None)
    if d['status']=='pending' and (datetime.now(timezone.utc)-d['created_at']).total_seconds()>600:
        d['status']='incomplete'
    return d
@app.post('/api/mdm/start')
async def start(body:Consent,request:Request,uid:int=Depends(admin)):
    if not body.consent: raise HTTPException(400,'Необходимо согласие и подтверждение принадлежности устройства')
    pool=request.app.state.pool
    # Limit starts globally; only one configured device is queried.
    async with pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute('SELECT pg_advisory_xact_lock(6012026)')
            if await conn.fetchval("SELECT EXISTS(SELECT 1 FROM mdm_checks_v06 WHERE created_at>now()-interval '60 seconds')"):
                raise HTTPException(429,'Повторная проверка доступна через минуту.')
            code=secrets.token_hex(16)
            row=await conn.fetchrow('INSERT INTO mdm_checks_v06(code) VALUES($1) RETURNING *',code)
    try: await run_in_threadpool(mdm.refresh)
    except mdm.MDMError as e:
        await pool.execute("UPDATE mdm_checks_v06 SET status='incomplete' WHERE code=$1",code)
        raise HTTPException(503,str(e))
    return report(row)
@app.post('/api/mdm/poll')
async def poll(body:Lookup,request:Request,uid:int=Depends(admin)):
    pool=request.app.state.pool;row=await row_for(pool,body.code)
    if report(row)['status']!='pending': return report(row)
    claimed=await pool.fetchval("UPDATE mdm_checks_v06 SET last_poll=now() WHERE code=$1 AND status='pending' AND (last_poll IS NULL OR last_poll<now()-interval '15 seconds') RETURNING code",body.code)
    if not claimed: return report(row)
    try:
        rows=await run_in_threadpool(mdm.read_inventory)
        status,count,matches=mdm.assess(rows,row['created_at'],mdm.denylist())
    except mdm.MDMError: return report(row)
    if status!='pending':
        row=await pool.fetchrow('UPDATE mdm_checks_v06 SET status=$2,app_count=$3,matches=$4 WHERE code=$1 RETURNING *',body.code,status,count,matches)
    return report(row)
@app.post('/api/mdm/result')
async def result(body:Lookup,request:Request,uid:int=Depends(user)):
    return report(await row_for(request.app.state.pool,body.code))
