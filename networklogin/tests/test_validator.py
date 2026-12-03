"""Unit tests for src.validator (predictable data, no randomness, no clock)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import validator  # noqa: E402

HEADER = "timestamp,source_ip,method,url,status_code,username,login_status\n"


class ValidatorHelpersTest(unittest.TestCase):
    def test_valid_ipv4(self):
        self.assertTrue(validator.is_valid_ip("192.168.1.1"))
        self.assertTrue(validator.is_valid_ip("10.0.0.1"))

    def test_valid_ipv6(self):
        self.assertTrue(validator.is_valid_ip("2001:db8::1"))
        self.assertTrue(validator.is_valid_ip("::1"))

    def test_invalid_ip(self):
        for value in ["1.2.3.4.5", "10.0.0", "not-an-ip", "999.999.1.1", ""]:
            self.assertFalse(validator.is_valid_ip(value), value)

    def test_valid_timestamp(self):
        self.assertTrue(validator.is_valid_timestamp("2026-12-01 08:00:00"))

    def test_invalid_timestamp(self):
        for value in ["2026/12/01 08:00:00", "not-a-date", "2026-12-01", ""]:
            self.assertFalse(validator.is_valid_timestamp(value), value)

    def test_valid_status_code(self):
        self.assertTrue(validator.is_valid_status_code("200"))
        self.assertTrue(validator.is_valid_status_code("401"))
        self.assertTrue(validator.is_valid_status_code(""))  # optional field

    def test_invalid_status_code(self):
        self.assertFalse(validator.is_valid_status_code("700"))
        self.assertFalse(validator.is_valid_status_code("20"))
        self.assertFalse(validator.is_valid_status_code("abc"))

    def test_valid_url(self):
        self.assertTrue(validator.is_valid_url("/products?id=5"))

    def test_invalid_url(self):
        self.assertFalse(validator.is_valid_url(""))
        self.assertFalse(validator.is_valid_url("/has space"))

    def test_valid_login_status(self):
        for value in ["SUCCESS", "FAILED", "N/A", ""]:
            self.assertTrue(validator.is_valid_login_status(value), value)

    def test_invalid_login_status(self):
        self.assertFalse(validator.is_valid_login_status("MAYBE"))


class ReadCsvRecordsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, name, rows):
        path = self.tmp / name
        path.write_text(HEADER + "".join(row + "\n" for row in rows), encoding="utf-8")
        return path

    def test_read_valid_records(self):
        path = self._write(
            "valid.csv",
            ["2026-12-01 08:00:00,10.0.0.1,GET,/index.html,200,alice,N/A"],
        )
        valid, invalid, duplicate, incomplete = validator.read_csv_records(path)
        self.assertEqual(len(valid), 1)
        self.assertEqual(valid[0]["source_ip"], "10.0.0.1")
        self.assertEqual(len(invalid), 0)
        self.assertEqual(len(duplicate), 0)
        self.assertEqual(len(incomplete), 0)

    def test_missing_required_url_is_incomplete(self):
        path = self._write("inc.csv", ["2026-12-01 08:00:00,10.0.0.1,GET,,200,alice,N/A"])
        valid, invalid, duplicate, incomplete = validator.read_csv_records(path)
        self.assertEqual(len(valid), 0)
        self.assertEqual(len(incomplete), 1)
        self.assertIn("url", incomplete[0]["reason"])

    def test_missing_required_timestamp_is_incomplete(self):
        path = self._write("inc2.csv", [",10.0.0.1,GET,/x,200,alice,N/A"])
        _v, _i, _d, incomplete = validator.read_csv_records(path)
        self.assertEqual(len(incomplete), 1)
        self.assertIn("timestamp", incomplete[0]["reason"])

    def test_invalid_ip_row_is_invalid(self):
        path = self._write("badip.csv", ["2026-12-01 08:00:00,1.2.3.4.5,GET,/x,200,alice,N/A"])
        _v, invalid, _d, _inc = validator.read_csv_records(path)
        self.assertEqual(len(invalid), 1)
        self.assertIn("source_ip", invalid[0]["reason"])

    def test_invalid_timestamp_row_is_invalid(self):
        path = self._write("badts.csv", ["2026/12/01 08:00:00,10.0.0.1,GET,/x,200,alice,N/A"])
        _v, invalid, _d, _inc = validator.read_csv_records(path)
        self.assertEqual(len(invalid), 1)
        self.assertIn("timestamp", invalid[0]["reason"])

    def test_duplicate_detection(self):
        row = "2026-12-01 08:00:00,10.0.0.1,GET,/x,200,alice,N/A"
        path = self._write("dup.csv", [row, row])
        valid, _i, duplicate, _inc = validator.read_csv_records(path)
        self.assertEqual(len(valid), 1)
        self.assertEqual(len(duplicate), 1)

    def test_malformed_rows_are_separated(self):
        path = self._write(
            "mal.csv",
            [
                "2026-12-01 08:00:00,,GET,/x,200,alice,N/A",       # missing ip
                "2026-12-01 08:00:10,10.0.0.1,GET,,200,alice,N/A",  # missing url
                "2026-12-01 08:00:20,10.0.0.1,GET,/y,200,alice,N/A",  # valid
            ],
        )
        valid, _i, _d, incomplete = validator.read_csv_records(path)
        self.assertEqual(len(valid), 1)
        self.assertEqual(len(incomplete), 2)

    def test_missing_columns_raise(self):
        path = self.tmp / "badcols.csv"
        path.write_text("timestamp,source_ip\n2026-12-01 08:00:00,10.0.0.1\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            validator.read_csv_records(path)

    def test_non_csv_extension_raises(self):
        path = self.tmp / "logs.txt"
        path.write_text(HEADER, encoding="utf-8")
        with self.assertRaises(ValueError):
            validator.read_csv_records(path)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            validator.read_csv_records(self.tmp / "nope.csv")

    def test_read_multiple_csv(self):
        first = self._write("a.csv", ["2026-12-01 08:00:00,10.0.0.1,GET,/a,200,alice,N/A"])
        second = self._write("b.csv", ["2026-12-01 08:00:01,10.0.0.2,GET,/b,200,bob,N/A"])
        valid, _i, _d, _inc, errors = validator.read_multiple_csv([first, second])
        self.assertEqual(len(valid), 2)
        self.assertEqual(errors, [])

    def test_read_multiple_csv_isolates_errors(self):
        good = self._write("good.csv", ["2026-12-01 08:00:00,10.0.0.1,GET,/a,200,alice,N/A"])
        bad = self.tmp / "missing.csv"
        valid, _i, _d, _inc, errors = validator.read_multiple_csv([good, bad])
        self.assertEqual(len(valid), 1)
        self.assertEqual(len(errors), 1)

    def test_cross_file_duplicates(self):
        row = "2026-12-01 08:00:00,10.0.0.1,GET,/a,200,alice,N/A"
        first = self._write("c1.csv", [row])
        second = self._write("c2.csv", [row])
        _v, _i, duplicate, _inc, _errors = validator.read_multiple_csv([first, second])
        self.assertEqual(len(duplicate), 1)

    def test_preprocess_normalises(self):
        records = [{"timestamp": " 2026-12-01 08:00:00 ", "source_ip": "10.0.0.1", "method": "get", "url": "/x", "status_code": "200", "username": "alice", "login_status": "success"}]
        cleaned = validator.preprocess(records)
        self.assertEqual(cleaned[0]["method"], "GET")
        self.assertEqual(cleaned[0]["login_status"], "SUCCESS")
        self.assertEqual(cleaned[0]["status_code"], 200)

    def test_validation_statistics(self):
        valid = [{}] * 3
        invalid = [{"reason": "invalid source_ip (not a valid IPv4/IPv6 address)"}]
        duplicate = [{"reason": "duplicate of an earlier record"}]
        incomplete = [{"reason": "missing required field 'url'"}]
        stats = validator.validation_statistics(valid, invalid, duplicate, incomplete)
        self.assertEqual(stats["total_records"], 6)
        self.assertEqual(stats["valid_records"], 3)
        self.assertEqual(stats["invalid_records"], 1)
        self.assertEqual(stats["duplicate_records"], 1)
        self.assertEqual(stats["incomplete_records"], 1)
        self.assertEqual(stats["invalid_ips"], 1)

    def test_export_validation_report(self):
        rejected = [
            validator._rejected(
                "invalid",
                "invalid source_ip (not a valid IPv4/IPv6 address)",
                2,
                "x.csv",
                {column: "" for column in validator.CSV_COLUMNS} | {"source_ip": "bad"},
            )
        ]
        out = self.tmp / "report.csv"
        validator.export_validation_report(out, rejected)
        content = out.read_text(encoding="utf-8")
        self.assertIn("record_type,reason,line,source_file", content)
        self.assertIn("invalid source_ip", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
