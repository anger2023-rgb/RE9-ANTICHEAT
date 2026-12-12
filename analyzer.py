"""Bounded static analysis of voluntarily selected files. Never execute or extract files."""
import hashlib
import io
import json
import plistlib
import re
import zipfile
import zlib
from xml.parsers.expat import ExpatError
from pathlib import PurePath

MAX_BYTES = 32 * 1024 * 1024
SMALL_BYTES = 1024 * 1024
EXTENSIONS = {'.ipa', '.cfg', '.ini', '.txt', '.json', '.shortcut', '.plist', '.mobileconfig'}
MARKERS = {
    'aimbot': 'Aimbot', 'wallhack': 'Wallhack', 'esp': 'ESP',
    'triggerbot': 'Triggerbot', 'norecoil': 'No recoil',
    'magicbullet': 'Magic bullet', 'speedhack': 'Speed hack',
}
TRUE = {'true', '1', 'on', 'yes', 'enabled'}
PAIR = re.compile(r'^\s*["\']?([a-zA-Z0-9_ -]{1,48})["\']?\s*[:=]\s*["\']?(true|1|on|yes|enabled)["\']?\s*(?:[,;#].*)?$', re.I)
SAFE_ID = re.compile(r'[A-Za-z0-9.-]{1,200}\Z')
SHORTCUT_ACTIONS = {
    'is.workflow.actions.runsshscript': 'Выполнение SSH-команды',
    'is.workflow.actions.runjavascript': 'Выполнение JavaScript',
    'is.workflow.actions.runjavascriptonwebpage': 'JavaScript на веб-странице',
    'is.workflow.actions.downloadurl': 'Сетевой запрос',
    'is.workflow.actions.openurl': 'Открытие URL',
    'is.workflow.actions.runworkflow': 'Запуск другой команды',
}
PROFILE_TYPES = {
    'com.apple.applicationaccess': 'Ограничения приложений',
    'com.apple.mdm': 'Управление устройством (MDM)',
    'com.apple.security.root': 'Корневой сертификат',
    'com.apple.security.pkcs12': 'Сертификат и ключ PKCS#12',
    'com.apple.vpn.managed': 'VPN',
    'com.apple.dnsSettings.managed': 'DNS',
    'com.apple.proxy.http.global': 'HTTP-прокси',
}

def normalized(k): return re.sub(r'[ _-]', '', k.lower())

def read_plist(data):
    if len(data) > SMALL_BYTES: raise ValueError('Метаданные превышают 1 МБ')
    return plistlib.loads(data)

def inspect_ipa(data, r):
    r['kind'] = 'IPA'
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries = z.infolist()
            if len(entries) > 20000:
                raise ValueError('Слишком много объектов в архиве')
            info = [x for x in entries if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', x.filename)]
            if len(info) != 1:
                raise ValueError('Не найден единственный основной Info.plist')
            i = info[0]
            if i.file_size > SMALL_BYTES or i.flag_bits & 1:
                raise ValueError('Недоступные или слишком большие метаданные')
            with z.open(i) as f: p = read_plist(f.read(SMALL_BYTES + 1))
            if not isinstance(p, dict): raise ValueError('Некорректный Info.plist')
            bid = p.get('CFBundleIdentifier', '')
            if isinstance(bid, str) and SAFE_ID.fullmatch(bid): r['details'].append('Bundle ID: ' + bid)
            ver = p.get('CFBundleShortVersionString', '')
            if isinstance(ver, str) and re.fullmatch(r'[0-9A-Za-z.\-]{1,40}', ver): r['details'].append('Версия: ' + ver)
            root = i.filename.rsplit('/',1)[0] + '/'
            libs = sum(1 for x in entries if x.filename.startswith(root) and x.filename.lower().endswith('.dylib'))
            r['details'].append(f'Библиотеки .dylib: {libs} (могут быть штатными)')
            provision = any(x.filename == root + 'embedded.mobileprovision' for x in entries)
            r['details'].append('Встроенный provisioning-профиль: ' + ('есть' if provision else 'не найден'))
            r['details'].append('Подпись, источник установки и исполняемый код не проверены.')
            r['coverage'] = 'partial'
    except (ValueError, OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile, plistlib.InvalidFileException, TypeError, KeyError, OverflowError, IndexError, RecursionError, EOFError, ExpatError, zlib.error):
        r['coverage'] = 'hash_only'
        r['details'].append('Не удалось безопасно прочитать структуру IPA; проверен только хеш.')

def inspect_text(data, r, ext):
    r['kind'] = 'CFG / текст'
    try:
        encoding = 'utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
        s = data.decode(encoding)
        if '\x00' in s: raise UnicodeError()
    except UnicodeError:
        r['details'].append('Не удалось прочитать текст; проверен только хеш.')
        return
    keys = set()
    for line in s.splitlines():
        m = PAIR.fullmatch(line)
        if m: keys.add(normalized(m.group(1)))
    if ext == '.json':
        try:
            todo = [json.loads(s)]
            while todo:
                p = todo.pop()
                if isinstance(p, dict):
                    for k,v in p.items():
                        if v is True or (type(v) is int and v == 1) or (isinstance(v,str) and v.lower() in TRUE): keys.add(normalized(k))
                        if isinstance(v,(dict,list)): todo.append(v)
                elif isinstance(p,list): todo.extend(x for x in p if isinstance(x,(dict,list)))
        except (ValueError,RecursionError):
            r['details'].append('JSON некорректен; выполнен только построчный анализ.')
    r['coverage'] = 'partial'
    r['indicators'].extend('Включённый параметр с названием '+MARKERS[k] for k in sorted(keys & MARKERS.keys()))
    r['details'].append('Проверены текстовые параметры; происхождение и фактическое использование файла неизвестны.')

def inspect_plist(data, r, ext):
    r['kind'] = 'Профиль iOS / команды'
    try: p = read_plist(data)
    except (ValueError, TypeError, OverflowError, IndexError, KeyError, RecursionError, EOFError, plistlib.InvalidFileException, ExpatError):
        r['details'].append('Формат закрыт, подписан или не распознан. Содержимое не проверено; доступен только хеш.')
        return
    if not isinstance(p, dict):
        r['details'].append('Не распознана структура документа; доступен только хеш.')
        return
    actions = p.get('WFWorkflowActions')
    payload = p.get('PayloadContent')
    if isinstance(actions, list):
        r['kind'] = 'Команда iOS'
        ids = {x.get('WFWorkflowActionIdentifier') for x in actions if isinstance(x,dict) and isinstance(x.get('WFWorkflowActionIdentifier'),str)}
        r['details'].append(f'Действий в предоставленной команде: {len(actions)}')
        r['details'].extend('Для ручной оценки: '+SHORTCUT_ACTIONS[k] for k in sorted(ids & SHORTCUT_ACTIONS.keys()))
        r['details'].append('Эти действия могут быть обычными. Параметры, ссылки и личные данные не включены в отчёт.')
        r['coverage'] = 'partial'
    elif p.get('PayloadType') == 'Configuration' and isinstance(payload,list):
        r['kind'] = 'Конфигурационный профиль iOS'
        types = {x.get('PayloadType') for x in payload if isinstance(x,dict) and isinstance(x.get('PayloadType'),str)}
        r['details'].append(f'Компонентов профиля: {len(payload)}')
        r['details'].extend('Тип компонента: '+PROFILE_TYPES[k] for k in sorted(types & PROFILE_TYPES.keys()))
        r['details'].append('Наличие типа компонента не доказывает нарушение. Подлинность, установка и доверие не проверены.')
        r['coverage'] = 'partial'
    else:
        r['details'].append('Нет поддерживаемой структуры команды или профиля; доступен только хеш.')

def analyze_file(name, data, known):
    ext = PurePath(name).suffix.lower()
    if ext not in EXTENSIONS: raise ValueError('Неподдерживаемый тип файла.')
    limit = MAX_BYTES if ext == '.ipa' else SMALL_BYTES
    if not 0 < len(data) <= limit: raise ValueError('Файл пуст или превышает лимит: IPA 32 МБ, остальные 1 МБ.')
    digest = hashlib.sha256(data).hexdigest()
    match = digest in known
    report = {'kind': ext, 'coverage':'hash_only', 'details':[], 'indicators':[]}
    if ext == '.ipa': inspect_ipa(data, report)
    elif ext in {'.shortcut','.plist','.mobileconfig'}: inspect_plist(data, report, ext)
    else: inspect_text(data, report, ext)
    return ext, digest, match, report
