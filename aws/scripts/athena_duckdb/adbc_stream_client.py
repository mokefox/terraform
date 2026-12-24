#!/usr/bin/env python3
"""Streaming Amazon Athena (DuckDB / Engine v3) client using ADBC (Apache Arrow).

Features:
  1. Integrates with `query_router.py` to select the optimal WorkGroup
     (Engine v3 vs DuckDB) and emit cost/safety warnings before execution.
  2. Streams results in Arrow RecordBatches (`fetch_record_batch`) so large
     analytical queries never materialize the full dataset into memory.
  3. Dry-run mode enabled by default when `--execute` is omitted, so CI and
     local reviews can inspect routing & ADBC URI without AWS credentials.

Note:
  The exact Python package / driver library name for the Athena ADBC preview
  driver can differ by distribution. Configure it via `--driver` or the
  `ATHENA_ADBC_DRIVER` environment variable (default: `adbc_driver_athena`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, List, Optional
from urllib.parse import urlencode

from query_router import RoutingDecision, route_query
from sql_safety import SQLInjectionError, validate_sql

_SAFE_REGION_RE = re.compile(r"^[a-z]{2}-[a-z]+-\d$")
_SAFE_WORKGROUP_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_S3_URI_RE = re.compile(r"^s3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](/[^\s?&;#]*)?$")
_SAFE_DRIVER_RE = re.compile(r"^[A-Za-z0-9_.-]+(\.(so|dylib|dll))?$")


@dataclass
class StreamStats:
    engine: str
    workgroup: str
    uri: str
    driver: str
    batches_read: int
    rows_read: int
    truncated_by_max_rows: bool
    output_parquet: Optional[str]
    reasons: List[str]
    warnings: List[str]


def build_athena_adbc_uri(
    region: str,
    workgroup: str,
    s3_output_location: Optional[str] = None,
) -> str:
    """Build an ADBC URI targeting an Amazon Athena workgroup with input validation.

    DuckDB workgroups using managed_query_results_configuration do not require
    `s3_output_location`; Engine v3 workgroups typically supply one (or enforce
    their workgroup default).
    """
    if not _SAFE_REGION_RE.match(region):
        raise ValueError(f"Invalid AWS region format: {region!r}")
    if not _SAFE_WORKGROUP_RE.match(workgroup):
        raise ValueError(f"Invalid Athena workgroup name: {workgroup!r}")

    params = {"workgroup": workgroup}
    if s3_output_location is not None:
        if not _SAFE_S3_URI_RE.match(s3_output_location):
            raise ValueError(f"Invalid s3_output_location URI: {s3_output_location!r}")
        params["s3_output_location"] = s3_output_location
    return f"athena://{region}.amazonaws.com:443?{urlencode(params, safe=':/')}"


def default_adbc_connector(driver: str, uri: str) -> Any:
    """Open an ADBC connection using `adbc_driver_manager.dbapi`."""
    try:
        import adbc_driver_manager.dbapi as adbc_dbapi  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "adbc-driver-manager is not installed. Run: "
            "pip install -r aws/scripts/athena_duckdb/requirements-adbc.txt"
        ) from exc

    return adbc_dbapi.connect(driver=driver, uri=uri)


def iter_record_batches(
    cursor: Any,
    max_rows: Optional[int] = None,
) -> Iterator[tuple[Any, int, bool]]:
    """Yield `(batch, rows_in_batch, truncated)` without loading all rows into RAM."""
    rows_so_far = 0
    truncated = False

    # Prefer Arrow RecordBatchReader streaming when supported by the ADBC driver
    if hasattr(cursor, "fetch_record_batch"):
        reader = cursor.fetch_record_batch()
        for batch in reader:
            batch_rows = batch.num_rows if hasattr(batch, "num_rows") else len(batch)
            if max_rows is not None and rows_so_far + batch_rows > max_rows:
                remaining = max(0, max_rows - rows_so_far)
                if remaining > 0 and hasattr(batch, "slice"):
                    yield batch.slice(0, remaining), remaining, True
                elif remaining > 0:
                    yield batch[:remaining], remaining, True
                truncated = True
                return
            rows_so_far += batch_rows
            yield batch, batch_rows, False
            if max_rows is not None and rows_so_far >= max_rows:
                truncated = True
                return
    else:
        raise RuntimeError("ADBC cursor does not expose fetch_record_batch() streaming API.")

    if truncated:
        return


def validate_driver_name(driver: str) -> str:
    if "\x00" in driver or ".." in driver or not _SAFE_DRIVER_RE.match(driver):
        raise ValueError(f"Unsafe ADBC driver identifier: {driver!r}")
    return driver


def validate_output_parquet_path(
    output_parquet: str,
    base_dir: Optional[str] = None,
) -> Path:
    if "\x00" in output_parquet:
        raise ValueError("Null byte not permitted in output_parquet path.")
    target = Path(output_parquet)
    if target.suffix.lower() != ".parquet":
        raise ValueError(f"output_parquet must end with '.parquet': {output_parquet!r}")
    if ".." in target.parts:
        raise ValueError(f"Path traversal ('..') not permitted in output_parquet: {output_parquet!r}")
    root = Path(base_dir or os.getcwd()).resolve()
    resolved = (root / target).resolve() if not target.is_absolute() else target.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(
            f"output_parquet path '{resolved}' escapes allowed directory '{root}'."
        ) from exc
    return resolved


def stream_query(
    sql: str,
    estimated_scan_gb: float,
    region: str = "ap-northeast-1",
    duckdb_workgroup: str = "acme-prod-analytics-duck-wg",
    v3_workgroup: str = "acme-prod-analytics-v3-wg",
    s3_output_location: Optional[str] = None,
    driver: Optional[str] = None,
    is_agent: bool = False,
    is_interactive: bool = False,
    force_engine: Optional[str] = None,
    max_rows: Optional[int] = None,
    output_parquet: Optional[str] = None,
    output_base_dir: Optional[str] = None,
    strict_security: bool = True,
    execute: bool = False,
    connector_fn: Optional[Callable[[str, str], Any]] = None,
    on_batch: Optional[Callable[[Any], None]] = None,
) -> StreamStats:
    """Route and optionally stream an Athena query via ADBC Arrow batches."""
    # Defense in depth: validate SQL & filesystem/driver inputs before routing or connecting
    validate_sql(sql, allow_write=False, allow_duckdb_io=False, strict=strict_security)

    decision: RoutingDecision = route_query(
        sql=sql,
        estimated_scan_gb=estimated_scan_gb,
        duckdb_workgroup=duckdb_workgroup,
        v3_workgroup=v3_workgroup,
        is_agent=is_agent,
        is_interactive=is_interactive,
        force_engine=force_engine,
        strict_security=strict_security,
    )

    resolved_driver = validate_driver_name(
        driver or os.environ.get("ATHENA_ADBC_DRIVER", "adbc_driver_athena")
    )
    resolved_parquet: Optional[str] = None
    if output_parquet is not None:
        resolved_parquet = str(
            validate_output_parquet_path(output_parquet, base_dir=output_base_dir)
        )
    effective_output = s3_output_location if decision.engine == "engine_v3" else None
    uri = build_athena_adbc_uri(
        region=region,
        workgroup=decision.workgroup,
        s3_output_location=effective_output,
    )

    if not execute:
        return StreamStats(
            engine=decision.engine,
            workgroup=decision.workgroup,
            uri=uri,
            driver=resolved_driver,
            batches_read=0,
            rows_read=0,
            truncated_by_max_rows=False,
            output_parquet=resolved_parquet,
            reasons=decision.reasons,
            warnings=decision.warnings,
        )

    connect = connector_fn or default_adbc_connector
    parquet_writer = None
    batches_read = 0
    rows_read = 0
    truncated = False

    try:
        with connect(resolved_driver, uri) as conn:
            with conn.cursor() as cursor:
                cursor.execute(sql.strip())
                for batch, batch_rows, was_truncated in iter_record_batches(cursor, max_rows=max_rows):
                    batches_read += 1
                    rows_read += batch_rows
                    if was_truncated:
                        truncated = True
                    if on_batch is not None:
                        on_batch(batch)
                    if resolved_parquet is not None:
                        import pyarrow.parquet as pq  # type: ignore[import-not-found]

                        if parquet_writer is None:
                            parquet_writer = pq.ParquetWriter(resolved_parquet, batch.schema)
                        parquet_writer.write_batch(batch)
    finally:
        if parquet_writer is not None:
            parquet_writer.close()

    return StreamStats(
        engine=decision.engine,
        workgroup=decision.workgroup,
        uri=uri,
        driver=resolved_driver,
        batches_read=batches_read,
        rows_read=rows_read,
        truncated_by_max_rows=truncated,
        output_parquet=resolved_parquet,
        reasons=decision.reasons,
        warnings=decision.warnings,
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Route and stream Amazon Athena (DuckDB / Engine v3) results via ADBC."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sql", help="SQL query string")
    group.add_argument("--sql-file", help="Path to SQL file")

    parser.add_argument("--estimated-gb", type=float, required=True, help="Estimated scan volume in GB")
    parser.add_argument("--region", default="ap-northeast-1")
    parser.add_argument("--duckdb-wg", default="acme-prod-analytics-duck-wg")
    parser.add_argument("--v3-wg", default="acme-prod-analytics-v3-wg")
    parser.add_argument("--s3-output", default=None, help="S3 output location (used only for Engine v3)")
    parser.add_argument("--driver", default=None, help="ADBC driver name or shared library path")
    parser.add_argument("--agent", action="store_true")
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--force-engine", choices=["duckdb", "engine_v3"], default=None)
    parser.add_argument("--max-rows", type=int, default=None, help="Safety cap on streamed rows")
    parser.add_argument("--output-parquet", default=None, help="Stream batches directly to a Parquet file")
    parser.add_argument("--output-base-dir", default=None, help="Allowed base directory for --output-parquet")
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Execute against AWS Athena via ADBC (default: dry-run)",
    )
    args = parser.parse_args(argv)

    if args.sql_file:
        with open(args.sql_file, "r", encoding="utf-8") as f:
            sql = f.read()
    else:
        sql = args.sql

    try:
        stats = stream_query(
            sql=sql,
            estimated_scan_gb=args.estimated_gb,
            region=args.region,
            duckdb_workgroup=args.duckdb_wg,
            v3_workgroup=args.v3_wg,
            s3_output_location=args.s3_output,
            driver=args.driver,
            is_agent=args.agent,
            is_interactive=args.interactive,
            force_engine=args.force_engine,
            max_rows=args.max_rows,
            output_parquet=args.output_parquet,
            output_base_dir=args.output_base_dir,
            execute=args.execute,
        )
    except SQLInjectionError as exc:
        print(json.dumps({"error": "sql_injection_blocked", "findings": exc.findings}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(asdict(stats), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
