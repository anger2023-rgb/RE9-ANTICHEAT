import hashlib
import unittest
from core import inspect_file, parse_hashes, valid_uid, MAX_BYTES

class CoreTests(unittest.TestCase):
    def test_uid(self):
        self.assertTrue(valid_uid('123456789'))
        self.assertFalse(valid_uid('abc123'))
        self.assertFalse(valid_uid('１２３４５'))
    def test_hash(self):
        data = b'example=true'
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(inspect_file('example.cfg', data, {digest}), ('.cfg', digest, True))
        self.assertFalse(inspect_file('example.cfg', data, set())[2])
    def test_reject(self):
        for name, data in [('test.apk', b'x'), ('test.cfg', b''), ('test.cfg', b'x'*(MAX_BYTES+1))]:
            with self.assertRaises(ValueError):
                inspect_file(name, data, set())
    def test_hash_config(self):
        self.assertEqual(parse_hashes(''), set())
        self.assertEqual(parse_hashes('A'*64), {'a'*64})
        with self.assertRaises(ValueError):
            parse_hashes('invalid')

if __name__ == '__main__':
    unittest.main()
