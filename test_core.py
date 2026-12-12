# Created and owned by Shoukhin.
import unittest,json,copy,tempfile
from pathlib import Path
from unittest.mock import patch,MagicMock
from core import run
E=json.loads(Path(__file__).with_name("example.json").read_text())
class Tests(unittest.TestCase):
    def test_canonical(self):
        from core import canonical;self.assertEqual(canonical(E),canonical(dict(reversed(list(E.items())))))
    def test_digest(self):
        self.assertEqual(run(E)["artifacts"][0]["bytes"],3)
    def test_duplicate(self):
        self.assertRaises(ValueError,run,dict(E,artifacts=E["artifacts"]*2))
    def test_actual_files(self):
        from core import check
        with tempfile.TemporaryDirectory() as td:(Path(td)/"demo.txt").write_bytes(b"abc");self.assertTrue(check(E,td))
    def test_tamper(self):
        from core import check
        with tempfile.TemporaryDirectory() as td:(Path(td)/"demo.txt").write_bytes(b"bad");self.assertRaises(ValueError,check,E,td)
    def test_sign_mock(self):
        from core import operate
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);(p/"demo.txt").write_bytes(b"abc");exe=p/"openssl";exe.touch();key=p/"key.pem";key.touch()
            def emit(args,**kw):Path(args[-1]).write_bytes(b"s"*64)
            with patch("core.subprocess.run",side_effect=emit):self.assertTrue(operate(E,p,exe,key,p/"sig.bin",True)["signed"])
