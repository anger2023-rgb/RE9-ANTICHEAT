import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
import mdm
class Tests(unittest.TestCase):
    def setUp(self):
        self.start=datetime.now(timezone.utc)-timedelta(seconds=30)
        self.row={'identifier':'example.test.app','last_seen_at':(self.start+timedelta(seconds=1)).isoformat()}
    def test_match(self): self.assertEqual(mdm.assess([self.row],self.start,{'example.test.app'})[0],'match')
    def test_no_match(self): self.assertEqual(mdm.assess([self.row],self.start,{'example.other'})[0],'no_match')
    def test_no_rules(self): self.assertEqual(mdm.assess([self.row],self.start,set())[0],'no_rules')
    def test_empty(self): self.assertEqual(mdm.assess([],self.start,{'x'})[0],'pending')
    def test_stale(self): self.assertEqual(mdm.assess([dict(self.row,last_seen_at=(self.start-timedelta(seconds=1)).isoformat())],self.start,{'x'})[0],'pending')
    def test_missing(self): self.assertEqual(mdm.assess([{}],self.start,{'x'})[0],'pending')
    def test_unsupervised(self):
        with patch.object(mdm,'configuration',return_value=('k','123')),patch.object(mdm,'request',return_value={'data':{'attributes':{'status':'enrolled','is_supervised':False,'model_name':'iPhone'}}}):
            with self.assertRaises(mdm.MDMError): mdm.approved_device()
    def test_pagination(self):
        with patch.object(mdm,'approved_device',return_value='123'),patch.object(mdm,'request',side_effect=[{'data':[{'id':1,'attributes':self.row}],'has_more':True},{'data':[{'id':2,'attributes':self.row}],'has_more':False}]):
            self.assertEqual(len(mdm.read_inventory()),2)
if __name__=='__main__': unittest.main()
