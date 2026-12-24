#!/usr/bin/env python3
"""Athena Engine v3 / DuckDB Query Router & Cost Estimator.

Routes analytical SQL queries to the most cost-effective Athena Workgroup:
  - Engine v3 ($5/TB scanned, hard bytes-scanned cutoff enforced)
  - DuckDB    ($0.35/DPU-hour, 100ms min, 1ms granularity, optimized for >=100GB,
               complex joins/aggregations/windows, DuckDB SQL syntax, and AI agents)

Dry-run by default: emits an `aws athena start-query-execution` JSON payload
without calling AWS APIs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import List, Optional

from sql_safety import SQLInjectionError, validate_sql

# Pricing references (dec 2026 preview rates, USD)
ENGINE_V3_USD_PER_TB = 5.0
DUCKDB_USD_PER_DPU_HOUR = 0.35
DUCKDB_MIN_BILL_SECONDS = 0.1  # 100ms minimum

RESERVED_WORKGROUP_NAMES = {"duckdb", "athena-duckdb", "athenaduckdb"}

DUCKDB_SYNTAX_PATTERNS = [
    (r"\bGROUP\s+BY\s+ALL\b", "GROUP BY ALL"),
    (r"\bQUALIFY\b", "QUALIFY"),
    (r"\bEXCLUDE\s*\(", "SELECT * EXCLUDE (...)"),
    (r"\bREPLACE\s*\(", "SELECT * REPLACE (...)"),
    (r"\bCOLUMNS\s*\(", "COLUMNS(...)"),
    (r"\bASOF\s+JOIN\b", "ASOF JOIN"),
    (r"\bPIVOT\b", "PIVOT"),
    (r"\bUNPIVOT\b", "UNPIVOT"),
    (r"\bLIST_AGG\b|\bSTRING_AGG\b", "DuckDB aggregate function"),
]

COMPLEX_ANALYTICAL_PATTERNS = [
    (r"\bOVER\s*\(", "window function"),
    (r"\bJOIN\b", "JOIN"),
    (r"\bPERCENTILE_CONT\b|\bAPPROX_QUANTILE\b|\bQUANTILE\b", "quantile/percentile"),
    (r"\bWITH\s+\w+\s+AS\s*\(", "CTE pipeline"),
]


@dataclass
class RoutingDecision:
    engine: str  # "duckdb" | "engine_v3"
    workgroup: str
    estimated_scan_gb: float
    estimated_v3_cost_usd: float
    estimated_duckdb_cost_usd: float
    reasons: List[str]
    warnings: List[str]
    aws_cli_payload: dict


def estimate_v3_cost_usd(scan_gb: float) -> float:
    # Engine v3 bills a 10 MB minimum per query
    effective_tb = max(scan_gb, 0.01) / 1024.0
    return round(effective_tb * ENGINE_V3_USD_PER_TB, 6)


def estimate_duckdb_cost_usd(
    scan_gb: float,
    complexity_score: int,
    estimated_dpu: Optional[int] = None,
    estimated_seconds: Optional[float] = None,
) -> float:
    """Rough planning estimate based on DPU-hour billing.

    Large queries (>= 100 GB) benefit from vectorized execution & DuckDB Scales,
    typically finishing with lower total cost than $5/TB scanning when compute-bound.
    """
    if estimated_dpu is None:
        if scan_gb >= 500:
            estimated_dpu = 16
        elif scan_gb >= 100:
            estimated_dpu = 8
        elif scan_gb >= 20 or complexity_score >= 3:
            estimated_dpu = 4
        else:
            estimated_dpu = 1

    if estimated_seconds is None:
        # Assume ~4 GB/s per DPU rough vectorized throughput + small startup
        throughput_gb_s = 4.0 * estimated_dpu
        compute_factor = 1.0 + (0.25 * complexity_score)
        estimated_seconds = max(
            DUCKDB_MIN_BILL_SECONDS,
            0.3 + (scan_gb * compute_factor) / throughput_gb_s,
        )

    billable_seconds = max(DUCKDB_MIN_BILL_SECONDS, estimated_seconds)
    cost = estimated_dpu * (billable_seconds / 3600.0) * DUCKDB_USD_PER_DPU_HOUR
    return round(cost, 6)


def analyze_sql(sql: str) -> tuple[List[str], List[str], List[str], int]:
    """Return (duckdb_syntax_hits, complexity_hits, warnings, join_count)."""
    upper_sql = re.sub(r"--.*?$", "", sql, flags=re.MULTILINE)
    upper_sql = re.sub(r"/\*.*?\*/", "", upper_sql, flags=re.DOTALL)

    duckdb_hits = [
        label for pattern, label in DUCKDB_SYNTAX_PATTERNS if re.search(pattern, upper_sql, re.IGNORECASE)
    ]
    complexity_hits = [
        label for pattern, label in COMPLEX_ANALYTICAL_PATTERNS if re.search(pattern, upper_sql, re.IGNORECASE)
    ]
    join_count = len(re.findall(r"\bJOIN\b", upper_sql, re.IGNORECASE))

    warnings: List[str] = []
    has_select_star = bool(re.search(r"\bSELECT\s+\*(?!\w)", upper_sql, re.IGNORECASE))
    has_limit = bool(re.search(r"\bLIMIT\s+\d+", upper_sql, re.IGNORECASE))
    has_where = bool(re.search(r"\bWHERE\b", upper_sql, re.IGNORECASE))
    has_date_filter = bool(re.search(r"\bevent_date\b|\bdate_trunc\b|\bCURRENT_DATE\b", upper_sql, re.IGNORECASE))

    if has_select_star and not has_limit:
        warnings.append("Unbounded SELECT * without LIMIT detected; project only required columns to cut cost.")
    if not has_where:
        warnings.append("No WHERE clause detected; full Iceberg table scan may occur.")
    elif not has_date_filter:
        warnings.append("WHERE clause does not reference event_date; verify partition/metadata pruning.")
    if re.search(r"\bCROSS\s+JOIN\b", upper_sql, re.IGNORECASE):
        warnings.append("CROSS JOIN detected; high risk of DPU/memory blow-up on DuckDB.")

    # Note: detailed multi-statement/DDL/DuckDB-I/O blocking is handled by sql_safety.validate_sql()
    # inside route_query(). Keep analyze_sql() pure for complexity & scan warnings.
    return duckdb_hits, complexity_hits, warnings, join_count


def validate_workgroup_name(name: str, engine: str) -> None:
    if engine == "duckdb" and name.lower() in RESERVED_WORKGROUP_NAMES:
        raise ValueError(
            f"Workgroup name '{name}' is reserved by Athena DuckDB ({sorted(RESERVED_WORKGROUP_NAMES)})."
        )


def route_query(
    sql: str,
    estimated_scan_gb: float,
    duckdb_workgroup: str,
    v3_workgroup: str,
    is_agent: bool = False,
    is_interactive: bool = False,
    force_engine: Optional[str] = None,
    large_query_threshold_gb: float = 100.0,
    strict_security: bool = True,
) -> RoutingDecision:
    if estimated_scan_gb < 0:
        raise ValueError("estimated_scan_gb must be >= 0")

    validate_workgroup_name(duckdb_workgroup, "duckdb")

    safety_report = validate_sql(
        sql,
        allow_write=False,
        allow_duckdb_io=False,
        strict=strict_security,
    )

    duckdb_hits, complexity_hits, warnings, join_count = analyze_sql(sql)
    warnings.extend(safety_report.warnings)
    if not strict_security:
        warnings.extend(safety_report.violations)
    complexity_score = len(complexity_hits) + max(0, join_count - 1) + (2 if duckdb_hits else 0)

    v3_cost = estimate_v3_cost_usd(estimated_scan_gb)
    duckdb_cost = estimate_duckdb_cost_usd(estimated_scan_gb, complexity_score)

    reasons: List[str] = []
    if force_engine in ("duckdb", "engine_v3"):
        engine = force_engine
        reasons.append(f"Forced engine selection: {force_engine}")
        if force_engine == "engine_v3" and duckdb_hits:
            warnings.append(
                f"DuckDB-specific syntax ({', '.join(duckdb_hits)}) may fail on Engine v3."
            )
    elif duckdb_hits:
        engine = "duckdb"
        reasons.append(f"DuckDB-native SQL syntax detected: {', '.join(duckdb_hits)}")
    elif estimated_scan_gb >= large_query_threshold_gb:
        engine = "duckdb"
        reasons.append(
            f"Estimated scan {estimated_scan_gb:.1f} GB >= threshold {large_query_threshold_gb:.1f} GB (DuckDB Scales / DPU pricing advantage)"
        )
    elif is_agent:
        engine = "duckdb"
        reasons.append("AI agent burst/exploratory workload favors DuckDB low-latency execution")
    elif join_count >= 2 or (is_interactive and complexity_score >= 2):
        engine = "duckdb"
        reasons.append(
            f"Complex analytical query (joins={join_count}, complexity={complexity_score}) favors vectorized DuckDB execution"
        )
    else:
        engine = "engine_v3"
        reasons.append(
            f"Small/predictable scan ({estimated_scan_gb:.1f} GB) suits Engine v3 with enforced bytes-scanned cutoff"
        )

    if engine == "duckdb":
        warnings.append(
            "Reminder: bytes_scanned_cutoff_per_query is NOT enforced on DuckDB workgroups; rely on DPU CloudWatch alarms & AWS Budgets."
        )

    target_wg = duckdb_workgroup if engine == "duckdb" else v3_workgroup
    payload = {
        "QueryString": sql.strip(),
        "WorkGroup": target_wg,
    }

    return RoutingDecision(
        engine=engine,
        workgroup=target_wg,
        estimated_scan_gb=estimated_scan_gb,
        estimated_v3_cost_usd=v3_cost,
        estimated_duckdb_cost_usd=duckdb_cost,
        reasons=reasons,
        warnings=warnings,
        aws_cli_payload=payload,
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify SQL queries between Athena Engine v3 and DuckDB workgroups."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sql", help="SQL query string")
    group.add_argument("--sql-file", help="Path to SQL file")

    parser.add_argument("--estimated-gb", type=float, required=True, help="Estimated scan volume in GB")
    parser.add_argument("--duckdb-wg", default="acme-prod-analytics-duck-wg", help="DuckDB workgroup name")
    parser.add_argument("--v3-wg", default="acme-prod-analytics-v3-wg", help="Engine v3 workgroup name")
    parser.add_argument("--agent", action="store_true", help="Mark as AI agent exploratory query")
    parser.add_argument("--interactive", action="store_true", help="Mark as interactive analysis query")
    parser.add_argument("--force-engine", choices=["duckdb", "engine_v3"], default=None)
    parser.add_argument("--threshold-gb", type=float, default=100.0)
    parser.add_argument(
        "--warn-only-sql",
        action="store_true",
        help="Downgrade SQL injection/DDL guardrails from hard block to warnings (not recommended for agents)",
    )
    args = parser.parse_args(argv)

    if args.sql_file:
        with open(args.sql_file, "r", encoding="utf-8") as f:
            sql = f.read()
    else:
        sql = args.sql

    try:
        decision = route_query(
            sql=sql,
            estimated_scan_gb=args.estimated_gb,
            duckdb_workgroup=args.duckdb_wg,
            v3_workgroup=args.v3_wg,
            is_agent=args.agent,
            is_interactive=args.interactive,
            force_engine=args.force_engine,
            large_query_threshold_gb=args.threshold_gb,
            strict_security=not args.warn_only_sql,
        )
    except SQLInjectionError as exc:
        print(json.dumps({"error": "sql_injection_blocked", "findings": exc.findings}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(asdict(decision), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
