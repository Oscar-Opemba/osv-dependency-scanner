import unittest
from unittest.mock import patch
from app import analyze

class FakeResponse:
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self): return b'{"vulns": [{"id":"TEST-1","summary":"demo"}]}'

class TestOSV(unittest.TestCase):
    @patch('app.urlopen', return_value=FakeResponse())
    def test_parses_vulnerability_count(self, _urlopen):
        result = analyze({'ecosystem':'PyPI','name':'demo','version':'1.0.0'})
        self.assertEqual(result['vulnerability_count'], 1)

if __name__ == '__main__': unittest.main()
