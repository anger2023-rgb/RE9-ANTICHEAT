import hashlib,hmac,json,unittest
from urllib.parse import urlencode
from core import inspect_file, parse_hashes
from bot import validate_init

TOKEN='test-token'
def signed(ts=1000):
    p={'auth_date':str(ts),'user':json.dumps({'id':123}),'query_id':'abc'}
    key=hmac.new(b'WebAppData',TOKEN.encode(),hashlib.sha256).digest()
    p['hash']=hmac.new(key,'\n'.join(f'{k}={v}' for k,v in sorted(p.items())).encode(),hashlib.sha256).hexdigest()
    return urlencode(p)
class Checks(unittest.TestCase):
    def test_signed(self): self.assertEqual(validate_init(signed(),TOKEN,1001),123)
    def test_expired(self):
        with self.assertRaises(ValueError): validate_init(signed(),TOKEN,5000)
    def test_tampered(self):
        with self.assertRaises(ValueError): validate_init(signed().replace('abc','xyz'),TOKEN,1001)
    def test_hash(self):
        h=hashlib.sha256(b'example').hexdigest(); self.assertEqual(inspect_file('game.cfg',b'example',parse_hashes(h)),('.cfg',h,True))
    def test_extension(self):
        with self.assertRaises(ValueError): inspect_file('a.apk',b'abc',set())
    def test_empty_db(self): self.assertFalse(inspect_file('game.cfg',b'example',set())[2])
