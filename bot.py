"""RE9INE Mini App. No device scan; no player/account IDs stored."""
import hashlib, hmac, json, os, re, secrets, time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import parse_qsl
from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form, Depends, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from core import parse_hashes
from analyzer import analyze_file, MAX_BYTES
from starlette.concurrency import run_in_threadpool
import asyncio
ANALYSIS_SLOTS = asyncio.Semaphore(2)
from ios_mode import issue_link, valid_link, profile_bytes

ROOT = Path(__file__).parent
TOKEN = os.getenv('BOT_TOKEN', '')
SUPERVISED_ENABLED = os.getenv('ENABLE_SUPERVISED_PROFILE', '') == '1'
KNOWN = parse_hashes(os.getenv('KNOWN_SHA256',''))
ADMIN_IDS = {int(x.strip()) for x in os.getenv('ADMIN_IDS','').split(',') if x.strip()}
SCHEMA = '''CREATE TABLE IF NOT EXISTS mini_checks (
 code TEXT PRIMARY KEY, platform TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
 file_ext TEXT, file_size INTEGER, sha256 TEXT, hash_match BOOLEAN, known_count INTEGER NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), reviewed_at TIMESTAMPTZ
)'''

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
    dsn=os.environ['DATABASE_URL']
    app.state.pool=await asyncpg.create_pool(dsn,min_size=1,max_size=5)
    try:
        await app.state.pool.execute(SCHEMA)
        await app.state.pool.execute("ALTER TABLE mini_checks ADD COLUMN IF NOT EXISTS analysis JSONB")
        yield
    finally: await app.state.pool.close()

app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
@app.middleware('http')
async def headers(request: Request, call_next):
    if request.url.path=='/api/check' and request.method=='POST':
        length=request.headers.get('content-length')
        if length is None or not length.isdecimal() or int(length)>MAX_BYTES+65536:
            from fastapi.responses import JSONResponse
            return JSONResponse({'detail':'Размер запроса превышен или не указан.'},status_code=413)
    response=await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='no-referrer'
    return response

@app.get('/')
async def index(): return FileResponse(ROOT/'index.html')
@app.get('/health')
async def health(): return {'ok':True,'version':'0.5'}
@app.get('/api/me')
async def me(uid: int=Depends(user)): return {'admin':uid in ADMIN_IDS,'telegram_id':uid,'supervised_enabled':SUPERVISED_ENABLED and uid in ADMIN_IDS}

@app.post('/api/check')
async def create(request:Request, platform:str=Form(...), consent:str=Form(...), file:UploadFile|None=File(None), uid:int=Depends(user)):
    if platform not in ('iOS','Android') or consent!='yes': raise HTTPException(400,'Выберите платформу и подтвердите согласие.')
    if file is None: raise HTTPException(400,'Выберите файл для анализа.')
    async with ANALYSIS_SLOTS:
        try:
            data=await file.read(MAX_BYTES+1)
            ext,digest,match,analysis=await run_in_threadpool(analyze_file,file.filename or '',data,KNOWN)
            size=len(data)
        except ValueError as e: raise HTTPException(400,str(e))
        finally: await file.close()
    code=secrets.token_hex(16)
    row=await request.app.state.pool.fetchrow('''INSERT INTO mini_checks(code,platform,file_ext,file_size,sha256,hash_match,known_count,analysis)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING *''',code,platform,ext,size,digest,match,len(KNOWN),json.dumps(analysis,ensure_ascii=False))
    return dict(row)

class Lookup(BaseModel): code:str
class Review(BaseModel): code:str; status:str

def valid_code(code):
    if not re.fullmatch('[a-f0-9]{32}',code): raise HTTPException(400,'Неверный код проверки')
    return code

@app.post('/api/result')
async def result(body:Lookup,request:Request,uid:int=Depends(user)):
    row=await request.app.state.pool.fetchrow('SELECT * FROM mini_checks WHERE code=$1',valid_code(body.code))
    if not row: raise HTTPException(404,'Проверка не найдена')
    return dict(row)
@app.get('/api/admin')
async def queue(request:Request,uid:int=Depends(admin)):
    return [dict(r) for r in await request.app.state.pool.fetch('SELECT * FROM mini_checks ORDER BY created_at DESC LIMIT 100')]
@app.post('/api/admin/review')
async def review(body:Review,request:Request,uid:int=Depends(admin)):
    if body.status not in ('reviewed','rejected'): raise HTTPException(400,'Неизвестный статус')
    row=await request.app.state.pool.fetchrow('UPDATE mini_checks SET status=$2,reviewed_at=now() WHERE code=$1 RETURNING *',valid_code(body.code),body.status)
    if not row: raise HTTPException(404,'Проверка не найдена')
    return dict(row)

@app.get('/ios')
async def ios_instructions():
    return FileResponse(ROOT/'ios.html')

@app.post('/api/admin/profile-link')
async def profile_link(uid:int=Depends(admin)):
    if not SUPERVISED_ENABLED:
        raise HTTPException(403,'Режим турнирных устройств отключён.')
    return {'path':'/ios/supervised?ticket='+issue_link(TOKEN),'expires_in':600}

@app.get('/ios/supervised')
async def supervised_page(ticket:str=''):
    if not SUPERVISED_ENABLED or not valid_link(ticket,TOKEN):
        raise HTTPException(403,'Ссылка недействительна или истекла.')
    return FileResponse(ROOT/'supervised.html')

@app.get('/ios/supervised/profile.mobileconfig')
async def download_profile(ticket:str='', consent:str=''):
    if not SUPERVISED_ENABLED or not valid_link(ticket,TOKEN) or consent!='yes':
        raise HTTPException(403,'Требуется действующая ссылка и согласие.')
    return Response(profile_bytes(),media_type='application/x-apple-aspen-config',headers={'Content-Disposition':'attachment; filename="RE9INE-tournament.mobileconfig"'})
