import tempfile
import unittest
from pathlib import Path

from log_analyzer import (
    analyze_log,
    format_text,
    parse_line,
    write_markdown_report,
)


SAMPLE_LINES = [
    '192.0.2.10 - - [03/Aug/2026:10:11:12 +0800] "GET /admin/login HTTP/1.1" 404 143 "-" "Mozilla/5.0"',
    '198.51.100.5 - - [03/Aug/2026:10:11:13 +0800] "POST /api/login HTTP/1.1" 200 512 "-" "curl/8.0"',
    '192.0.2.10 - - [03/Aug/2026:10:11:14 +0800] "GET /admin/login HTTP/1.1" 404 143 "-" "Mozilla/5.0"',
    '198.51.100.5 - - [03/Aug/2026:10:11:15 +0800] "POST /api/login HTTP/1.1" 200 512 "-" "curl/8.0"',
]


class LogAnalyzerTests(unittest.TestCase):
    def test_parse_valid_line(self) -> None:
        record = parse_line(SAMPLE_LINES[0])
        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.ip, "192.0.2.10")
        self.assertEqual(record.method, "GET")
        self.assertEqual(record.url, "/admin/login")
        self.assertEqual(record.status, 404)

    def test_parse_invalid_line_returns_none(self) -> None:
        self.assertIsNone(parse_line("not a valid access log line"))
        self.assertIsNone(parse_line(""))

    def test_analyze_log_counts_metrics(self) -> None:
        result = analyze_log(SAMPLE_LINES)
        self.assertEqual(result.total, 4)
        self.assertEqual(result.ips["192.0.2.10"], 2)
        self.assertEqual(result.ips["198.51.100.5"], 2)
        self.assertEqual(result.urls["/admin/login"], 2)
        self.assertEqual(result.urls["/api/login"], 2)
        self.assertEqual(result.statuses["404"], 2)
        self.assertEqual(result.statuses["200"], 2)
        self.assertEqual(result.methods["GET"], 2)
        self.assertEqual(result.methods["POST"], 2)

    def test_format_text_contains_top_ip(self) -> None:
        result = analyze_log(SAMPLE_LINES)
        text = format_text(result, top_n=1)
        self.assertIn("Parsed lines: 4", text)
        self.assertIn("192.0.2.10", text)

    def test_write_markdown_report(self) -> None:
        result = analyze_log(SAMPLE_LINES)
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.md"
            write_markdown_report(result, top_n=2, output_path=report_path)
            content = report_path.read_text(encoding="utf-8")

        self.assertIn("# SOC Web Log Analysis Report", content)
        self.assertIn("| IP | Count |", content)
        self.assertIn("| /admin/login | 2 |", content)


if __name__ == "__main__":
    unittest.main()
