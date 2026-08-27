import json
import unittest
from unittest.mock import patch

import app


class Response:
    status = 200
    headers = {}
    def __init__(self, payload): self.payload = payload
    def read(self, _limit=-1): return self.payload
    def __enter__(self): return self
    def __exit__(self, *args): pass


class TestOsvDomainHardening(unittest.TestCase):
    def test_invalid_vulnerability_shape_is_returned_as_error(self):
        response = Response(json.dumps({'vulns': {}}).encode())
        with patch('app.open_no_redirect', return_value=response):
            result = app.analyze({'ecosystem': 'PyPI', 'name': 'requests', 'version': '2.0'})
        self.assertIn('error', result)

    def test_non_object_response_is_returned_as_error(self):
        response = Response(json.dumps(['unexpected']).encode())
        with patch('app.open_no_redirect', return_value=response):
            result = app.analyze({'ecosystem': 'PyPI', 'name': 'requests', 'version': '2.0'})
        self.assertIn('error', result)


if __name__ == '__main__': unittest.main()
