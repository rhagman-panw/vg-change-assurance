"""Tests for load_inventory_from_csv() in pre_post_checks_html.py.

Run with:  python -m unittest test_inventory_csv -v
"""
import os
import tempfile
import unittest

from pre_post_checks_html import load_inventory_from_csv


def load(text: str):
    """Write *text* to a temporary CSV file and load it as an inventory."""
    fd, path = tempfile.mkstemp(suffix=".csv")
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as fh:
            fh.write(text)
        return load_inventory_from_csv(path)
    finally:
        os.unlink(path)


class NoHeaderTests(unittest.TestCase):
    """A CSV without a header row must return every row as a host."""

    def test_single_ip_is_kept(self):
        self.assertEqual(load("192.168.4.16\n"), ["192.168.4.16"])

    def test_ips_of_equal_length_are_all_kept(self):
        self.assertEqual(
            load("192.168.4.16\n192.168.4.17\n192.168.4.18\n"),
            ["192.168.4.16", "192.168.4.17", "192.168.4.18"],
        )

    def test_ips_of_different_length_are_all_kept(self):
        self.assertEqual(
            load("192.168.4.16\n10.0.0.1\n10.0.0.2\n"),
            ["192.168.4.16", "10.0.0.1", "10.0.0.2"],
        )

    def test_mix_of_hostnames_and_ips_is_loaded(self):
        self.assertEqual(
            load("fw-edge-01\n192.168.4.16\n10.0.0.1\n"),
            ["fw-edge-01", "192.168.4.16", "10.0.0.1"],
        )

    def test_ip_followed_by_hostnames_is_loaded(self):
        self.assertEqual(
            load("192.168.4.16\nfw-edge-01\nfw-core-02\n"),
            ["192.168.4.16", "fw-edge-01", "fw-core-02"],
        )

    def test_first_column_is_used_when_there_are_extra_columns(self):
        self.assertEqual(
            load("192.168.4.16,fw-edge-01\n10.0.0.1,fw-core-02\n10.0.0.2,fw-dc-03\n"),
            ["192.168.4.16", "10.0.0.1", "10.0.0.2"],
        )

    def test_single_row_with_extra_columns_is_kept(self):
        self.assertEqual(load("192.168.4.16,fw-edge-01\n"), ["192.168.4.16"])

    def test_blank_lines_and_crlf_are_ignored(self):
        self.assertEqual(load("192.168.4.16\r\n\r\n10.0.0.1\r\n"), ["192.168.4.16", "10.0.0.1"])

    def test_surrounding_whitespace_is_stripped(self):
        self.assertEqual(load("  192.168.4.16  \n10.0.0.1\n"), ["192.168.4.16", "10.0.0.1"])


class HeaderTests(unittest.TestCase):
    """A header row is recognised by a known column name and skipped."""

    def test_readme_example_with_single_column_header(self):
        self.assertEqual(load("host\nfw1.example.com\n10.0.0.1\n"), ["fw1.example.com", "10.0.0.1"])

    def test_header_names_are_case_insensitive(self):
        self.assertEqual(load("Hostname\n192.168.4.16\n"), ["192.168.4.16"])

    def test_named_column_is_used_when_not_first(self):
        self.assertEqual(
            load("site,ip\nsite-a,192.168.4.16\nsite-b,10.0.0.1\n"),
            ["192.168.4.16", "10.0.0.1"],
        )

    def test_rows_missing_the_named_column_are_skipped(self):
        self.assertEqual(load("site,ip\nsite-a,192.168.4.16\nsite-b\n"), ["192.168.4.16"])

    def test_header_only_file_returns_no_hosts(self):
        self.assertEqual(load("host\n"), [])

    def test_utf8_bom_before_header_is_ignored(self):
        self.assertEqual(load("\ufeffhost\n192.168.4.16\n"), ["192.168.4.16"])


class EmptyFileTests(unittest.TestCase):
    def test_empty_file_returns_no_hosts(self):
        self.assertEqual(load(""), [])

    def test_whitespace_only_file_returns_no_hosts(self):
        self.assertEqual(load("\n  \n"), [])


if __name__ == "__main__":
    unittest.main()
