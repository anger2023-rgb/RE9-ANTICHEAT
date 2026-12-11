"""Optional restrictions profile for organization-owned supervised iPhones only.
No MDM, root CA, VPN, identifiers, callbacks, or remote control.
"""
import hashlib
import hmac
import plistlib
import time
from uuid import UUID, uuid5

TTL = 600
NS = UUID('39e3dc81-5dd4-4d6e-a02b-ad1a78f2a344')


def issue_link(secret: str, now: int | None = None) -> str:
    if not secret:
        raise ValueError('missing server secret')
    exp = str((int(time.time()) if now is None else now) + TTL)
    mac = hmac.new(secret.encode(), ('supervised-profile-v1:'+exp).encode(), hashlib.sha256).hexdigest()
    return exp + '.' + mac


def valid_link(value: str, secret: str, now: int | None = None) -> bool:
    if not secret or len(value) > 100:
        return False
    try:
        exp, _ = value.split('.', 1)
        n = int(exp)
        current = int(time.time()) if now is None else now
        if not current < n <= current + TTL:
            return False
        return hmac.compare_digest(value, issue_link(secret, n - TTL))
    except (ValueError, TypeError):
        return False


def profile_bytes() -> bytes:
    prefix = 'app.re9ine.tournament.restrictions'
    payload = {
        'PayloadType': 'com.apple.applicationaccess',
        'PayloadVersion': 1,
        'PayloadIdentifier': prefix + '.install',
        'PayloadUUID': str(uuid5(NS, 'install')).upper(),
        'PayloadDisplayName': 'Запрет установки приложений',
        'allowAppInstallation': False,
    }
    profile = {
        'PayloadType': 'Configuration',
        'PayloadVersion': 1,
        'PayloadIdentifier': prefix,
        'PayloadUUID': str(uuid5(NS, 'profile')).upper(),
        'PayloadDisplayName': 'RE9INE — турнирное устройство',
        'PayloadDescription': 'Только для контролируемых iPhone. Запрещает установку и обновление приложений до удаления профиля. Не проверяет читы. Не содержит сертификатов или MDM.',
        'PayloadOrganization': 'RE9INE',
        'PayloadRemovalDisallowed': False,
        'PayloadContent': [payload],
    }
    return plistlib.dumps(profile)
