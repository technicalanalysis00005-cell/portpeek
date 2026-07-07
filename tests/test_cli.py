"""Tests for portpeek CLI module."""

import unittest
import json
from unittest.mock import patch
from io import StringIO

from portpeek.cli import format_table, format_json
from portpeek.scanner import ScanResult, PortResult


class TestFormatting(unittest.TestCase):
    def setUp(self):
        self.result = ScanResult(
            host="example.com",
            ip="93.184.216.34",
            scan_time=1.23,
            ports=[
                PortResult(port=22, state="closed", service="ssh", response_time=50.0),
                PortResult(port=80, state="open", service="http", response_time=12.3),
                PortResult(port=443, state="open", service="https", response_time=15.1),
            ],
        )

    def test_format_table_contains_host(self):
        output = format_table(self.result)
        self.assertIn("example.com", output)
        self.assertIn("93.184.216.34", output)

    def test_format_table_contains_ports(self):
        output = format_table(self.result)
        self.assertIn("22", output)
        self.assertIn("80", output)
        self.assertIn("443", output)

    def test_format_table_contains_services(self):
        output = format_table(self.result)
        self.assertIn("ssh", output)
        self.assertIn("http", output)

    def test_format_table_contains_stats(self):
        output = format_table(self.result)
        self.assertIn("2/3", output)
        self.assertIn("1.23s", output)

    def test_format_json_valid(self):
        output = format_json(self.result)
        data = json.loads(output)
        self.assertEqual(data["host"], "example.com")
        self.assertEqual(data["total_open"], 2)
        self.assertEqual(data["total_scanned"], 3)

    def test_format_json_open_ports(self):
        output = format_json(self.result)
        data = json.loads(output)
        self.assertEqual(data["open_ports"], [80, 443])

    def test_format_json_port_details(self):
        output = format_json(self.result)
        data = json.loads(output)
        port_80 = next(p for p in data["ports"] if p["port"] == 80)
        self.assertEqual(port_80["state"], "open")
        self.assertEqual(port_80["service"], "http")


if __name__ == "__main__":
    unittest.main()
