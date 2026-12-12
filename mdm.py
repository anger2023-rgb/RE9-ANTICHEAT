"""Limited inventory integration for one approved, supervised tournament iPhone."""
import base64, json, os, re
from datetime import datetime, timezone
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

BASE='https://a.simplemdm.com/api/v1'
class MDMError(Exception): pass
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
opener=build_opener(NoRedirect())

def configuration():
    key=os.getenv('SIMPLEMDM_API_KEY','').strip()
    device=os.getenv('MDM_TEST_DEVICE_ID','').strip()
    if not key or not re.fullmatch(r'[1-9][0-9]{0,15}',device):
        raise MDMError('MDM не настроен: требуется API-ключ и ID тестового устройства.')
    return key,device

def enrollment_url():
    url=os.getenv('MDM_ENROLLMENT_URL','').strip()
    try:
        p=urlsplit(url)
        if p.scheme=='https' and p.netloc=='a.simplemdm.com' and p.path.startswith('/enroll/'):
            return url
    except ValueError: pass
    return ''

def request(path,method='GET',query=None):
    key,_=configuration()
    url=BASE+path+('?' + urlencode(query) if query else '')
    auth=base64.b64encode((key+':').encode()).decode()
    try:
        with opener.open(Request(url,method=method,headers={'Authorization':'Basic '+auth,'Accept':'application/json'}),timeout=10) as r:
            raw=r.read(2_000_001)
            if len(raw)>2_000_000: raise ValueError()
            return json.loads(raw) if raw else {}
    except Exception:
        raise MDMError('MDM не ответил или отказал в доступе. Проверьте подключение и разрешения.') from None

def approved_device():
    _,device=configuration()
    try:
        a=request('/devices/'+device,query={'show_secrets':'false'})['data']['attributes']
        if a.get('status')!='enrolled' or a.get('is_supervised') is not True or not str(a.get('model_name','')).startswith('iPhone'):
            raise MDMError('Разрешено только зарегистрированное контролируемое турнирное устройство iPhone.')
    except (KeyError,TypeError): raise MDMError('Не удалось подтвердить тип устройства.') from None
    return device

def refresh():
    device=approved_device()
    request('/devices/'+device+'/refresh','POST')

def read_inventory():
    device=approved_device()
    rows=[];cursor=None
    for _ in range(10):
        params={'limit':100}
        if cursor is not None: params['starting_after']=cursor
        result=request('/devices/'+device+'/installed_apps',query=params)
        page=result.get('data')
        if not isinstance(page,list) or type(result.get('has_more')) is not bool: raise MDMError('Неполный ответ MDM.')
        for entry in page:
            a=entry.get('attributes',{})
            rows.append({'identifier':a.get('identifier'),'last_seen_at':a.get('last_seen_at')})
        if not result['has_more']: return rows
        if not page or page[-1].get('id') is None or page[-1]['id']==cursor: break
        cursor=page[-1]['id']
    raise MDMError('Не удалось получить все страницы инвентаризации.')

def denylist():
    return {x.strip() for x in os.getenv('MDM_DENY_BUNDLE_IDS','').split(',') if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.\-]{1,199}',x.strip())}

def assess(rows, started, known):
    """Never infer cleanliness from stale or missing records or an empty list."""
    def stamp(v):
        try:
            t=datetime.fromisoformat(v.replace('Z','+00:00'))
            return t if t.tzinfo else None
        except (ValueError,TypeError,AttributeError): return None
    identifiers=[]
    for r in rows:
        t=stamp(r.get('last_seen_at')); name=r.get('identifier')
        if not t or t<started or t>datetime.now(timezone.utc) or not isinstance(name,str) or not name:
            return 'pending',0,[]
        identifiers.append(name)
    if not identifiers: return 'pending',0,[]
    matches=sorted(set(identifiers)&known)
    return ('match' if matches else 'no_match' if known else 'no_rules'),len(set(identifiers)),matches
