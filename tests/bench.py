#!/usr/bin/env python3
"""Benchmark omnibuf-sqlite vs SQLite native json_extract and jsonb_extract on 100k rows."""

import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build"
ROWS = int(os.environ.get("OMNIBUF_BENCH_ROWS", "100000"))
RUNS = int(os.environ.get("OMNIBUF_BENCH_RUNS", "5"))


def find_sqlite3() -> str:
    if os.environ.get("SQLITE3_BIN"):
        return os.environ["SQLITE3_BIN"]
    hb = "/opt/homebrew/opt/sqlite/bin/sqlite3"
    if os.path.exists(hb):
        return hb
    return "sqlite3"


def find_extension() -> Path:
    for name in ("omnibuf.dylib", "omnibuf.so", "omnibuf.dll"):
        p = BUILD_DIR / name
        if p.exists():
            return p
    raise FileNotFoundError(f"Compiled omnibuf extension not found in {BUILD_DIR}")


def run_sqlite(sqlite3_bin: str, db_path: str, ext_path: Path, sql: str) -> str:
    res = subprocess.run(
        [sqlite3_bin, "-bail", db_path],
        input=f".load {ext_path}\n{sql}\n",
        text=True,
        capture_output=True,
        check=True,
    )
    return res.stdout.strip()


def bench_query(sqlite3_bin: str, db_path: str, ext_path: Path, query: str, runs: int) -> tuple[float, str]:
    # Warmup
    out = run_sqlite(sqlite3_bin, db_path, ext_path, query)
    times_ms = []
    for _ in range(runs):
        t0 = time.perf_counter()
        out = run_sqlite(sqlite3_bin, db_path, ext_path, query)
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    times_ms.sort()
    median_ms = times_ms[len(times_ms) // 2]
    return median_ms, out


def main() -> None:
    sqlite3_bin = find_sqlite3()
    ext_path = find_extension()
    sqlite_ver = subprocess.check_output([sqlite3_bin, "--version"], text=True).strip()

    with tempfile.TemporaryDirectory(prefix="omnibuf_sqlite_bench_") as tmpdir:
        tmp = Path(tmpdir)
        db_obuf_raw = str(tmp / "obuf_raw.db")
        db_obuf_f0 = str(tmp / "obuf_f0.db")
        db_json = str(tmp / "json.db")
        db_jsonb = str(tmp / "jsonb.db")

        # Realistic PeerUpdate-like payload with nested field #9 -> field #3 (location.city)
        # Cities cycle across 10 POPs so 'FRA' matches 10% of rows (10,000 rows).
        cities = ["FRA", "NYC", "SJC", "LHR", "NRT", "SIN", "AMS", "SYD", "ORD", "DFW"]
        case_city = "CASE (x % 10) " + " ".join(
            f"WHEN {i} THEN '{c}'" for i, c in enumerate(cities)
        ) + " END"

        payload_json_expr = (
            "'{\"field_1\":' || (64500 + (x % 100)) || "
            "',\"field_2\":\"edge-rtr-' || printf('%06d', x) || '\"' || "
            "',\"field_3\":' || (1700000000 + x) || "
            "',\"field_4\":' || (-40 - (x % 50)) || "
            "',\"field_5\":' || (CASE WHEN x % 2 = 0 THEN 'true' ELSE 'false' END) || "
            "',\"field_6\":' || printf('%.2f', 1.25 + (x % 100) * 0.1) || "
            "',\"field_7\":[\"backbone\",\"ipv6\",\"bgp\"]' || "
            "',\"field_8\":{\"region\":\"global\",\"tier\":1,\"asn\":' || (64500 + (x % 100)) || '}' || "
            "',\"field_9\":{\"field_1\":\"pop-' || (x % 10) || '\",\"field_2\":' || (x % 360) || ',\"field_3\":\"' || (" + case_city + ") || '\"}}'"
        )

        named_json_expr = (
            "'{\"asn\":' || (64500 + (x % 100)) || "
            "',\"router_id\":\"edge-rtr-' || printf('%06d', x) || '\"' || "
            "',\"timestamp\":' || (1700000000 + x) || "
            "',\"rssi_dbm\":' || (-40 - (x % 50)) || "
            "',\"active\":' || (CASE WHEN x % 2 = 0 THEN 'true' ELSE 'false' END) || "
            "',\"latency_ms\":' || printf('%.2f', 1.25 + (x % 100) * 0.1) || "
            "',\"tags\":[\"backbone\",\"ipv6\",\"bgp\"]' || "
            "',\"meta\":{\"region\":\"global\",\"tier\":1,\"asn\":' || (64500 + (x % 100)) || '}' || "
            "',\"location\":{\"pop\":\"pop-' || (x % 10) || '\",\"rack\":' || (x % 360) || ',\"city\":\"' || (" + case_city + ") || '\"}}'"
        )

        populate_template = """
        PRAGMA journal_mode = OFF;
        PRAGMA synchronous = OFF;
        CREATE TABLE events (id INTEGER PRIMARY KEY, payload {col_type} NOT NULL);
        WITH RECURSIVE cnt(x) AS (
          SELECT 1
          UNION ALL
          SELECT x + 1 FROM cnt WHERE x < {rows}
        )
        INSERT INTO events(id, payload)
        SELECT x, {expr} FROM cnt;
        VACUUM;
        """

        print(f"Populating {ROWS:,} rows across 4 databases...")
        run_sqlite(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            populate_template.format(
                col_type="BLOB",
                rows=ROWS,
                expr=f"omnibuf_from_json({payload_json_expr}, 0)",
            ),
        )
        run_sqlite(
            sqlite3_bin,
            db_obuf_f0,
            ext_path,
            populate_template.format(
                col_type="BLOB",
                rows=ROWS,
                expr=f"omnibuf_from_json({named_json_expr}, 1)",
            ),
        )
        run_sqlite(
            sqlite3_bin,
            db_json,
            ext_path,
            populate_template.format(
                col_type="TEXT",
                rows=ROWS,
                expr=named_json_expr,
            ),
        )
        run_sqlite(
            sqlite3_bin,
            db_jsonb,
            ext_path,
            populate_template.format(
                col_type="BLOB",
                rows=ROWS,
                expr=f"jsonb({named_json_expr})",
            ),
        )

        size_obuf_raw = os.path.getsize(db_obuf_raw)
        size_obuf_f0 = os.path.getsize(db_obuf_f0)
        size_json = os.path.getsize(db_json)
        size_jsonb = os.path.getsize(db_jsonb)

        avg_bytes_obuf_raw = float(run_sqlite(sqlite3_bin, db_obuf_raw, ext_path, "SELECT avg(length(payload)) FROM events;"))
        avg_bytes_obuf_f0 = float(run_sqlite(sqlite3_bin, db_obuf_f0, ext_path, "SELECT avg(length(payload)) FROM events;"))
        avg_bytes_json = float(run_sqlite(sqlite3_bin, db_json, ext_path, "SELECT avg(length(payload)) FROM events;"))
        avg_bytes_jsonb = float(run_sqlite(sqlite3_bin, db_jsonb, ext_path, "SELECT avg(length(payload)) FROM events;"))

        print(f"Benchmarking full-table nested extraction ({RUNS} runs, median)...")
        t_obuf_num, c1 = bench_query(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, '9.3') = 'FRA';",
            RUNS,
        )
        t_obuf_var, c2 = bench_query(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, 9, 3) = 'FRA';",
            RUNS,
        )
        t_obuf_f0, c3 = bench_query(
            sqlite3_bin,
            db_obuf_f0,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, 'location.city') = 'FRA';",
            RUNS,
        )
        t_json, c4 = bench_query(
            sqlite3_bin,
            db_json,
            ext_path,
            "SELECT count(*) FROM events WHERE json_extract(payload, '$.location.city') = 'FRA';",
            RUNS,
        )
        t_jsonb, c5 = bench_query(
            sqlite3_bin,
            db_jsonb,
            ext_path,
            "SELECT count(*) FROM events WHERE jsonb_extract(payload, '$.location.city') = 'FRA';",
            RUNS,
        )

        expected = str(ROWS // 10)
        assert c1 == expected and c2 == expected and c3 == expected and c4 == expected and c5 == expected, (
            f"Count mismatch: {c1}, {c2}, {c3}, {c4}, {c5} (expected {expected})"
        )

        results = {
            "meta": {
                "rows": ROWS,
                "runs": RUNS,
                "sqlite_version": sqlite_ver,
                "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
                "extension_bytes": os.path.getsize(ext_path),
            },
            "storage": {
                "omnibuf_raw": {"db_bytes": size_obuf_raw, "avg_payload_bytes": round(avg_bytes_obuf_raw, 2)},
                "omnibuf_field0": {"db_bytes": size_obuf_f0, "avg_payload_bytes": round(avg_bytes_obuf_f0, 2)},
                "sqlite_json": {"db_bytes": size_json, "avg_payload_bytes": round(avg_bytes_json, 2)},
                "sqlite_jsonb": {"db_bytes": size_jsonb, "avg_payload_bytes": round(avg_bytes_jsonb, 2)},
            },
            "queries_median_ms": {
                "omnibuf_get_text_dot_path": round(t_obuf_num, 2),
                "omnibuf_get_text_variadic_int": round(t_obuf_var, 2),
                "omnibuf_get_text_field0_name": round(t_obuf_f0, 2),
                "sqlite_json_extract": round(t_json, 2),
                "sqlite_jsonb_extract": round(t_jsonb, 2),
            },
        }

        out_path = ROOT / "testdata" / "benchmarks.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(results, indent=2))
        print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
