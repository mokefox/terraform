"""SQL Injection, Multi-Statement, and DuckDB Exfiltration Guardrails.

Designed for Amazon Athena (DuckDB / Engine v3) analytical and AI-agent clients:
  - Normalizes SQL comments and single-quoted string literals while rejecting
    unclosed literals/comments and null bytes (parser-differential tricks).
  - Blocks multi-statement execution (`;`), mutating/DDL/DCL statements, and
    DuckDB local-file / network / secret-exfiltration primitives when running
    in read-only analytical mode.
  - Provides strict identifier, ISO date, and integer validators so callers
    never interpolate untrusted strings directly into SQL.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

MUTATING_OR_ADMIN_KEYWORDS = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "UPSERT",
    "REPLACE",
    "DROP",
    "TRUNCATE",
    "ALTER",
    "CREATE",
    "GRANT",
    "REVOKE",
    "ATTACH",
    "DETACH",
    "INSTALL",
    "LOAD",
    "UNLOAD",
    "COPY",
    "EXPORT",
    "IMPORT",
    "PRAGMA",
    "CALL",
    "EXECUTE",
    "PREPARE",
    "DEALLOCATE",
    "VACUUM",
    "CHECKPOINT",
    "SET",
    "RESET",
    "USE",
)

# DuckDB built-in file / network / environment functions that could be abused for
# SSRF, credential theft, or unauthorized S3/local file reads via SQL injection.
DUCKDB_DANGEROUS_FUNCTIONS = (
    "read_csv",
    "read_csv_auto",
    "read_parquet",
    "read_json",
    "read_json_auto",
    "read_ndjson",
    "read_text",
    "read_blob",
    "parquet_scan",
    "csv_scan",
    "glob",
    "getenv",
    "current_setting",
    "duckdb_secrets",
    "http_get",
    "http_post",
    "sniff_csv",
)

_TAUTOLOGY_PATTERNS = [
    re.compile(r"\bOR\s+1\s*=\s*1\b", re.IGNORECASE),
    re.compile(r"\bOR\s+TRUE\b", re.IGNORECASE),
    re.compile(r"\bOR\s+'([^']+)'\s*=\s*'\1'", re.IGNORECASE),
]

_ALLOWED_EVENT_TYPES = frozenset({"purchase", "refund", "view", "click", "login", "logout"})


class SQLInjectionError(ValueError):
    """Raised when SQL input violates read-only or anti-injection guardrails."""

    def __init__(self, findings: Sequence[str]):
        self.findings = list(findings)
        super().__init__("SQL blocked by injection guardrail: " + "; ".join(self.findings))


@dataclass
class SQLSafetyReport:
    safe: bool
    violations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    normalized_sql: str = ""


def _strip_comments_and_literals(sql: str) -> tuple[str, List[str]]:
    """Replace comments with whitespace and single-quoted string contents with `''`.

    Detects unclosed string literals and unclosed block comments to defeat
    SQL parser-differential attacks.
    """
    violations: List[str] = []
    out: List[str] = []
    i = 0
    n = len(sql)

    while i < n:
        ch = sql[i]

        # Line comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                violations.append("Unclosed block comment detected (/* without */).")
                break
            out.append(" ")
            i = end + 2
            continue

        # Single-quoted string literal (handles '' escaping)
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                violations.append("Unclosed single-quoted string literal detected.")
                break
            out.append("''")
            continue

        out.append(ch)
        i += 1

    return "".join(out), violations


def validate_sql(
    sql: str,
    *,
    allow_write: bool = False,
    allow_duckdb_io: bool = False,
    strict: bool = True,
) -> SQLSafetyReport:
    """Validate SQL against injection, multi-statement, and exfiltration risks."""
    violations: List[str] = []
    warnings: List[str] = []

    if not isinstance(sql, str) or not sql.strip():
        violations.append("SQL query must be a non-empty string.")
        report = SQLSafetyReport(safe=False, violations=violations)
        if strict:
            raise SQLInjectionError(violations)
        return report

    if "\x00" in sql:
        violations.append("Null byte (\\x00) detected in SQL input.")

    # Check tautology patterns against comment-stripped raw text (so 'a'='a' is visible)
    raw_no_comments = re.sub(r"--.*?$", " ", sql, flags=re.MULTILINE)
    raw_no_comments = re.sub(r"/\*.*?\*/", " ", raw_no_comments, flags=re.DOTALL)
    for pat in _TAUTOLOGY_PATTERNS:
        if pat.search(raw_no_comments):
            warnings.append(f"Suspicious tautology pattern detected: {pat.pattern}")

    # Detect comment-obfuscated keyword splitting (e.g., DR/**/OP)
    if re.search(r"[A-Za-z]/\*.*?\*/[A-Za-z]", sql, flags=re.DOTALL):
        violations.append("Inline comment inside SQL token detected (possible obfuscation).")

    normalized, parse_violations = _strip_comments_and_literals(sql)
    violations.extend(parse_violations)

    # Multi-statement check (permit a single optional trailing semicolon)
    stripped = normalized.strip()
    if stripped.endswith(";"):
        stripped = stripped[:-1].rstrip()
    if ";" in stripped:
        violations.append("Multiple SQL statements (';') are prohibited.")

    # Enforce read-only analytical query shape unless explicitly permitted
    if not allow_write:
        for kw in MUTATING_OR_ADMIN_KEYWORDS:
            if re.search(rf"\b{kw}\b", stripped, re.IGNORECASE):
                violations.append(f"Disallowed SQL keyword '{kw}' in read-only mode.")

        # First keyword must be SELECT, WITH, or EXPLAIN/DESCRIBE
        first_match = re.match(r"^\s*\(?\s*([A-Za-z]+)", stripped)
        if not first_match or first_match.group(1).upper() not in {"SELECT", "WITH", "EXPLAIN", "DESCRIBE"}:
            violations.append("Read-only queries must start with SELECT, WITH, EXPLAIN, or DESCRIBE.")

    # Block DuckDB file/network/secret-reading functions
    if not allow_duckdb_io:
        for fn in DUCKDB_DANGEROUS_FUNCTIONS:
            if re.search(rf"\b{fn}\s*\(", stripped, re.IGNORECASE):
                violations.append(f"Disallowed DuckDB I/O or secret function '{fn}()'.")

    report = SQLSafetyReport(
        safe=len(violations) == 0,
        violations=violations,
        warnings=warnings,
        normalized_sql=stripped,
    )
    if strict and not report.safe:
        raise SQLInjectionError(report.violations)
    return report


def quote_identifier(identifier: str) -> str:
    if not _IDENT_RE.match(identifier):
        raise ValueError(f"Unsafe SQL identifier: {identifier!r}")
    return f'"{identifier}"'


def validate_s3tables_fqdn(bucket: str, namespace: str, table: str) -> str:
    if not _BUCKET_RE.match(bucket):
        raise ValueError(f"Unsafe S3 Tables bucket name: {bucket!r}")
    ns_q = quote_identifier(namespace)
    tbl_q = quote_identifier(table)
    return f'"s3tablescatalog/{bucket}".{ns_q}.{tbl_q}'


def validate_iso_date(value: str) -> str:
    if not _DATE_RE.match(value):
        raise ValueError(f"Invalid ISO date format (expected YYYY-MM-DD): {value!r}")
    datetime.date.fromisoformat(value)  # validates calendar range (e.g. rejects 2026-02-31)
    return value


def validate_positive_int(value: int, *, min_value: int = 1, max_value: int = 100000) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Expected integer, got {type(value).__name__}")
    if value < min_value or value > max_value:
        raise ValueError(f"Integer {value} out of allowed bounds [{min_value}, {max_value}]")
    return value


def escape_sql_literal(value: str) -> str:
    if "\x00" in value:
        raise ValueError("Null byte not permitted in SQL string literal")
    return "'" + value.replace("'", "''") + "'"


def render_safe_event_query(
    *,
    bucket: str,
    namespace: str,
    table: str,
    start_date: str,
    end_date: str,
    tenant_id: Optional[str] = None,
    event_types: Optional[Sequence[str]] = None,
    limit: int = 1000,
) -> str:
    """Build a read-only, partition-pruned Iceberg query safely from validated inputs."""
    fqdn = validate_s3tables_fqdn(bucket, namespace, table)
    s_date = validate_iso_date(start_date)
    e_date = validate_iso_date(end_date)
    if s_date > e_date:
        raise ValueError("start_date must be <= end_date")
    safe_limit = validate_positive_int(limit, min_value=1, max_value=100000)

    where_clauses = [f"event_date BETWEEN DATE '{s_date}' AND DATE '{e_date}'"]

    if tenant_id is not None:
        if not _TENANT_RE.match(tenant_id):
            raise ValueError(f"Unsafe tenant_id: {tenant_id!r}")
        where_clauses.append(f"tenant_id = {escape_sql_literal(tenant_id)}")

    if event_types:
        cleaned = []
        for et in event_types:
            if et not in _ALLOWED_EVENT_TYPES:
                raise ValueError(f"Disallowed event_type: {et!r}")
            cleaned.append(escape_sql_literal(et))
        where_clauses.append(f"event_type IN ({', '.join(cleaned)})")

    where_sql = " AND ".join(where_clauses)
    sql = (
        "SELECT event_id, event_ts, event_date, tenant_id, event_type, amount "
        f"FROM {fqdn} "
        f"WHERE {where_sql} "
        "ORDER BY event_ts DESC "
        f"LIMIT {safe_limit}"
    )
    validate_sql(sql, allow_write=False, allow_duckdb_io=False, strict=True)
    return sql
