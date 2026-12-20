import unittest
from scanner import parse_ports


class TestPortScanner(unittest.TestCase):
    def test_parse_single_and_range(self):
        self.assertEqual(parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_invalid_port_raises(self):
        with self.assertRaises(ValueError):
            parse_ports("70000")


if __name__ == "__main__":
    unittest.main()
