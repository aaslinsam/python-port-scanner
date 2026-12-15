import argparse
import socket
import unittest

import port_scanner as ps


class Tests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(ps.parse_ports("80,22,20-22"), [20, 21, 22, 80])
        for bad in ("", "abc", "0", "65536", "90-80", "1-", "-5"):
            with self.subTest(bad), self.assertRaises(argparse.ArgumentTypeError):
                ps.parse_ports(bad)

    def test_open_and_closed(self):
        with socket.socket() as srv, socket.socket() as unused:
            srv.bind(("127.0.0.1", 0))
            srv.listen()
            unused.bind(("127.0.0.1", 0))  # bound but not listening, so it refuses
            open_port, closed_port = srv.getsockname()[1], unused.getsockname()[1]
            result = ps.scan("127.0.0.1", [open_port, closed_port], timeout=5)
        self.assertEqual(result, {open_port: "open", closed_port: "closed"})


if __name__ == "__main__":
    unittest.main()
