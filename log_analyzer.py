"""Analyze web access logs for SOC-style triage.

The parser accepts the common combined log format used by Nginx and Apache:

    IP - user [time] "METHOD URL PROTOCOL" STATUS SIZE "referer" "user-agent"
"""

from __future__ import annotations

import argparse
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, TextIO

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) '
    r'(?P<url>\S+)(?: (?P<protocol>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


@dataclass(frozen=True)
class LogRecord:
    ip: str
    time: str
    method: str
    url: str
    protocol: str
    status: int
    size: str


@dataclass
class AnalysisResult:
    total: int
    ips: Counter[str]
    urls: Counter[str]
    statuses: Counter[str]
    methods: Counter[str]


def parse_line(line: str) -> LogRecord | None:
    """Parse one combined-format log line, returning None for non-matching lines."""
    match = LOG_PATTERN.match(line)
    if match is None:
        return None

    data = match.groupdict()
    return LogRecord(
        ip=data["ip"],
        time=data["time"],
        method=data["method"],
        url=data["url"],
        protocol=data["protocol"] or "",
        status=int(data["status"]),
        size=data["size"],
    )


def analyze_log(lines: Iterable[str]) -> AnalysisResult:
    """Count IPs, URLs, HTTP methods, and status codes from log lines."""
    total = 0
    ips: Counter[str] = Counter()
    urls: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    methods: Counter[str] = Counter()

    for line in lines:
        record = parse_line(line.strip())
        if record is None:
            continue

        total += 1
        ips[record.ip] += 1
        urls[record.url] += 1
        statuses[str(record.status)] += 1
        methods[record.method] += 1

    return AnalysisResult(
        total=total,
        ips=ips,
        urls=urls,
        statuses=statuses,
        methods=methods,
    )


def format_text(result: AnalysisResult, top_n: int = 10) -> str:
    """Return a plain-text summary suitable for terminal output."""
    lines = [f"Parsed lines: {result.total}", ""]

    lines.append("Top IPs:")
    lines.extend(
        f"{ip:<16} {count}" for ip, count in result.ips.most_common(top_n)
    )
    lines.append("")

    lines.append("Top URLs:")
    lines.extend(
        f"{url:<40} {count}" for url, count in result.urls.most_common(top_n)
    )
    lines.append("")

    lines.append("Status codes:")
    lines.extend(
        f"{status:<6} {count}" for status, count in result.statuses.most_common()
    )
    lines.append("")

    lines.append("HTTP methods:")
    lines.extend(
        f"{method:<10} {count}" for method, count in result.methods.most_common()
    )

    return "\n".join(lines)


def _escape_markdown_cell(value: object) -> str:
    return str(value).replace("|", "\\|")


def _write_table(
    output: TextIO, headers: list[str], rows: Iterable[tuple[object, object]]
) -> None:
    output.write("| " + " | ".join(headers) + " |\n")
    output.write("| " + " | ".join("---" for _ in headers) + " |\n")
    for left, right in rows:
        output.write(
            f"| {_escape_markdown_cell(left)} | {_escape_markdown_cell(right)} |\n"
        )


def write_markdown_report(
    result: AnalysisResult, top_n: int, output_path: Path
) -> None:
    """Write a Markdown report with the most relevant SOC triage metrics."""
    with output_path.open("w", encoding="utf-8", newline="\n") as output:
        output.write("# SOC Web Log Analysis Report\n\n")
        output.write(f"- Parsed lines: {result.total}\n")

        output.write("\n## Top IPs\n\n")
        _write_table(output, ["IP", "Count"], result.ips.most_common(top_n))

        output.write("\n## Top URLs\n\n")
        _write_table(output, ["URL", "Count"], result.urls.most_common(top_n))

        output.write("\n## Status Codes\n\n")
        _write_table(
            output, ["Status", "Count"], result.statuses.most_common()
        )

        output.write("\n## HTTP Methods\n\n")
        _write_table(
            output, ["Method", "Count"], result.methods.most_common()
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze web access logs for SOC triage."
    )
    parser.add_argument("log", type=Path, help="path to a web access log file")
    parser.add_argument(
        "--top", type=int, default=10, help="number of top entries to show"
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="optional Markdown report output path",
    )
    args = parser.parse_args()

    try:
        lines = args.log.open("r", encoding="utf-8", errors="replace")
    except OSError as exc:
        parser.error(f"cannot open log file: {exc}")

    with lines:
        result = analyze_log(lines)

    print(format_text(result, args.top))

    if args.report is not None:
        write_markdown_report(result, args.top, args.report)
        print(f"\nReport written: {args.report}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
