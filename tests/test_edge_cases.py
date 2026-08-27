import unittest
from app import analyze

class TestOSVEdgeCases(unittest.TestCase):
    def test_rejects_unknown_ecosystem_before_network(self):
        result = analyze({'ecosystem':'Unknown','name':'demo','version':'1.0.0'})
        self.assertIn('error', result)

if __name__ == '__main__': unittest.main()
