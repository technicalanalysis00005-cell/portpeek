"""Tests for portpeek scanner module."""

import unittest
from portpeek.scanner import (
    get_service_name,
    parse_port_range,
    parse_ports,
    check_port,
    resolve_host,
    SERVICE_MAP,
    PRESETS,
)


class TestServiceName(unittest.TestCase):
    def test_known_ports(self):
        self.assertEqual(get_service_name(80), "http")
        self.assertEqual(get_service_name(443), "https")
        self.assertEqual(get_service_name(22), "ssh")
        self.assertEqual(get_service_name(3306), "mysql")

    def test_unknown_port(self):
        self.assertEqual(get_service_name(99999), "")
        self.assertEqual(get_service_name(1), "")


class TestPortParsing(unittest.TestCase):
    def test_single_port(self):
        result = parse_port_range("80")
        self.assertEqual(result, [80])

    def test_range(self):
        result = parse_port_range("1-5")
        self.assertEqual(result, [1, 2, 3, 4, 5])

    def test_invalid_range(self):
        with self.assertRaises(ValueError):
            parse_port_range("100-50")

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_port_range("0-100")

    def test_parse_ports_csv(self):
        result = parse_ports("22,80,443")
        self.assertEqual(result, [22, 80, 443])

    def test_parse_ports_mixed(self):
        result = parse_ports("22,80-82,443")
        self.assertEqual(result, [22, 80, 81, 82, 443])

    def test_parse_ports_dedup(self):
        result = parse_ports("80,80,443")
        self.assertEqual(result, [80, 443])


class TestPresets(unittest.TestCase):
    def test_all_presets_exist(self):
        for name in ["web", "db", "mail", "ssh"]:
            self.assertIn(name, PRESETS)

    def test_preset_ports_are_valid(self):
        for name, ports in PRESETS.items():
            for port in ports:
                self.assertGreaterEqual(port, 1)
                self.assertLessEqual(port, 65535)


class TestResolveHost(unittest.TestCase):
    def test_localhost(self):
        ip = resolve_host("localhost")
        self.assertEqual(ip, "127.0.0.1")

    def test_invalid_host(self):
        with self.assertRaises(ValueError):
            resolve_host("this.host.definitely.does.not.exist.invalid")


class TestCheckPort(unittest.TestCase):
    def test_localhost_closed(self):
        # Port 1 is almost certainly closed
        result = check_port("127.0.0.1", 1, timeout=0.5)
        self.assertEqual(result.port, 1)
        self.assertEqual(result.state, "closed")

    def test_result_fields(self):
        result = check_port("127.0.0.1", 1, timeout=0.5)
        self.assertIsInstance(result.port, int)
        self.assertIn(result.state, ["open", "closed"])
        self.assertIsInstance(result.response_time, float)


if __name__ == "__main__":
    unittest.main()
