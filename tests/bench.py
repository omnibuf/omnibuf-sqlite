#!/usr/bin/env python3
"""1,000,000-row PeerUpdate benchmark: omnibuf-sqlite vs SQLite native json_extract and jsonb_extract."""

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
ROWS = int(os.environ.get("OMNIBUF_BENCH_ROWS", "1000000"))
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
    env = {**os.environ, "SQLITE_TMPDIR": str(Path(db_path).parent)}
    res = subprocess.run(
        [sqlite3_bin, "-bail", db_path],
        input=f".load {ext_path}\n{sql}\n",
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    if res.returncode != 0:
        raise RuntimeError(f"sqlite3 failed (rc={res.returncode}):\n{res.stderr}\n{res.stdout}")
    return res.stdout.strip()


def bench_query(
    sqlite3_bin: str, db_path: str, ext_path: Path, query: str, runs: int
) -> tuple[float, list[float], str]:
    env = {**os.environ, "SQLITE_TMPDIR": str(Path(db_path).parent)}
    script_lines = [
        f".load {ext_path}",
        "PRAGMA temp_store = MEMORY;",
        query,  # warmup
        ".timer on",
    ]
    for _ in range(runs):
        script_lines.append(query)
    res = subprocess.run(
        [sqlite3_bin, "-bail", db_path],
        input="\n".join(script_lines) + "\n",
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    if res.returncode != 0:
        raise RuntimeError(f"sqlite3 failed (rc={res.returncode}):\n{res.stderr}\n{res.stdout}")
    times_ms: list[float] = []
    out_lines: list[str] = []
    for line in (res.stdout + "\n" + res.stderr).splitlines():
        if line.startswith("Run Time: real "):
            parts = line.split()
            times_ms.append(round(float(parts[3]) * 1000.0, 2))
        elif line.strip():
            out_lines.append(line.strip())
    if len(times_ms) != runs:
        raise RuntimeError(f"Expected {runs} timer lines, got {len(times_ms)}:\n{res.stdout}\n{res.stderr}")
    sorted_t = sorted(times_ms)
    median_ms = sorted_t[len(sorted_t) // 2]
    # Collect the last query's output (lines after the last warmup/run boundary)
    per_run = len(out_lines) // (runs + 1)
    last_out = "\n".join(out_lines[-per_run:]) if per_run > 0 else ""
    return median_ms, times_ms, last_out


def build_peer_update_templates() -> list[tuple[int, str, str]]:
    """Build 10 canonical 11-field PeerUpdate templates (numeric keys + named keys)."""
    cities = [
        ("FRA", "eu-central-1", "FRA-Equinix-FR5", 50.1109, 8.6821),
        ("IAD", "us-east-1", "IAD-Equinix-DC11", 38.9531, -77.4565),
        ("SJC", "us-west-1", "SJC-CoreSite-SV5", 37.3639, -121.9289),
        ("NRT", "ap-northeast-1", "NRT-Equinix-TY2", 35.7720, 140.3929),
        ("SIN", "ap-southeast-1", "SIN-Equinix-SG3", 1.3644, 103.9915),
        ("AMS", "eu-west-1", "AMS-NIKHEF-AM7", 52.3105, 4.7683),
        ("LHR", "eu-west-2", "LHR-Telehouse-THN", 51.4700, -0.4543),
        ("SYD", "ap-southeast-2", "SYD-Equinix-SY4", -33.9399, 151.1753),
        ("GRU", "sa-east-1", "GRU-Equinix-SP4", -23.4356, -46.4731),
        ("ORD", "us-central-1", "ORD-Equinix-CH4", 41.9742, -87.9073),
    ]
    out: list[tuple[int, str, str]] = []
    for idx, (city, region, dc, lat, lon) in enumerate(cities):
        c_low = city.lower()
        named = {
            "asn": 64512 + idx,
            "router_id": f"edge-rtr-{c_low}01.core.backbone.net",
            "active": True,
            "uptime_sec": 1849203 + idx * 1000,
            "rssi_dbm": -62 - idx,
            "cpu_load": 0.42875,
            "tags": ["tier1", "ebgp", region, f"ixp-{c_low}"],
            "prefixes": [167772160, 172032000, 3232235520, 2886729728, 134744072, 134743040],
            "location": {
                "region": region,
                "datacenter": dc,
                "city": city,
                "rack": 42,
                "latitude": lat,
                "longitude": lon,
            },
            "neighbors": [
                {
                    "peer_asn": 3356,
                    "router": f"ae0.{c_low}1.level3.net",
                    "latency_us": 850,
                    "established": True,
                },
                {
                    "peer_asn": 1299,
                    "router": "ffm-b5-link.telia.net",
                    "latency_us": 920,
                    "established": True,
                },
                {
                    "peer_asn": 174,
                    "router": "be2040.ccr41.atlas.cogentco.com",
                    "latency_us": 1120,
                    "established": True,
                },
                {
                    "peer_asn": 2914,
                    "router": "ae-12.r24.de.bb.gin.ntt.net",
                    "latency_us": 980,
                    "established": False,
                },
            ],
            "sequence": 9876543210 + idx,
        }
        numeric = {
            "field_1": named["asn"],
            "field_2": named["router_id"],
            "field_3": named["active"],
            "field_4": named["uptime_sec"],
            "field_5": named["rssi_dbm"],
            "field_6": named["cpu_load"],
            "field_7": named["tags"],
            "field_8": named["prefixes"],
            "field_9": {
                "field_1": region,
                "field_2": dc,
                "field_3": city,
                "field_4": 42,
                "field_5": lat,
                "field_6": lon,
            },
            "field_10": [
                {
                    "field_1": n["peer_asn"],
                    "field_2": n["router"],
                    "field_3": n["latency_us"],
                    "field_4": n["established"],
                }
                for n in named["neighbors"]
            ],
            "field_11": named["sequence"],
        }
        out.append(
            (
                idx,
                json.dumps(numeric, separators=(",", ":")),
                json.dumps(named, separators=(",", ":")),
            )
        )
    return out


def sql_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def main() -> None:
    sqlite3_bin = find_sqlite3()
    ext_path = find_extension()
    sqlite_ver = subprocess.check_output([sqlite3_bin, "--version"], text=True).strip()
    templates = build_peer_update_templates()

    with tempfile.TemporaryDirectory(prefix="omnibuf_sqlite_bench_", dir="/tmp") as tmpdir:
        tmp = Path(tmpdir)
        db_obuf_raw = str(tmp / "obuf_raw.db")
        db_obuf_f0 = str(tmp / "obuf_f0.db")
        db_obuf_split = str(tmp / "obuf_split.db")
        db_json = str(tmp / "json.db")
        db_jsonb = str(tmp / "jsonb.db")

        def populate(db_path: str, col_type: str, expr_fn) -> None:
            values_sql = ",\n".join(
                f"({idx}, {expr_fn(num_json, named_json)})"
                for idx, num_json, named_json in templates
            )
            sql = f"""
            PRAGMA journal_mode = OFF;
            PRAGMA synchronous = OFF;
            PRAGMA temp_store = MEMORY;
            CREATE TEMP TABLE templates (idx INTEGER PRIMARY KEY, payload {col_type} NOT NULL);
            INSERT INTO templates(idx, payload) VALUES
            {values_sql};
            CREATE TABLE events (id INTEGER PRIMARY KEY, payload {col_type} NOT NULL);
            WITH RECURSIVE cnt(x) AS (
              SELECT 1
              UNION ALL
              SELECT x + 1 FROM cnt WHERE x < {ROWS}
            )
            INSERT INTO events(id, payload)
            SELECT cnt.x, t.payload
            FROM cnt
            JOIN templates t ON t.idx = (cnt.x % 10);
            DROP TABLE templates;
            """
            run_sqlite(sqlite3_bin, db_path, ext_path, sql)

        def populate_split(db_path: str) -> None:
            values_sql = ",\n".join(
                f"({idx}, omnibuf_from_json({sql_quote(named_json)}, 1))"
                for idx, _num_json, named_json in templates
            )
            sql = f"""
            PRAGMA journal_mode = OFF;
            PRAGMA synchronous = OFF;
            PRAGMA temp_store = MEMORY;
            CREATE TEMP TABLE full_templates (idx INTEGER PRIMARY KEY, payload BLOB NOT NULL);
            INSERT INTO full_templates(idx, payload) VALUES
            {values_sql};
            CREATE TABLE schemas (id INTEGER PRIMARY KEY, meta BLOB NOT NULL);
            INSERT INTO schemas(id, meta)
            SELECT 1, omnibuf_extract_schema(payload) FROM full_templates WHERE idx = 0;
            CREATE TEMP TABLE templates (idx INTEGER PRIMARY KEY, payload BLOB NOT NULL);
            INSERT INTO templates(idx, payload)
            SELECT idx, omnibuf_strip_schema(payload) FROM full_templates;
            CREATE TABLE events (id INTEGER PRIMARY KEY, schema_id INTEGER NOT NULL, payload BLOB NOT NULL);
            WITH RECURSIVE cnt(x) AS (
              SELECT 1
              UNION ALL
              SELECT x + 1 FROM cnt WHERE x < {ROWS}
            )
            INSERT INTO events(id, schema_id, payload)
            SELECT cnt.x, 1, t.payload
            FROM cnt
            JOIN templates t ON t.idx = (cnt.x % 10);
            DROP TABLE templates;
            DROP TABLE full_templates;
            """
            run_sqlite(sqlite3_bin, db_path, ext_path, sql)

        print(f"Populating {ROWS:,} canonical 11-field PeerUpdate rows across 5 SQLite databases...")
        t_pop = time.perf_counter()
        populate(
            db_obuf_raw,
            "BLOB",
            lambda num_j, _named_j: f"omnibuf_from_json({sql_quote(num_j)}, 0)",
        )
        populate(
            db_obuf_f0,
            "BLOB",
            lambda _num_j, named_j: f"omnibuf_from_json({sql_quote(named_j)}, 1)",
        )
        populate_split(db_obuf_split)
        populate(
            db_json,
            "TEXT",
            lambda _num_j, named_j: sql_quote(named_j),
        )
        populate(
            db_jsonb,
            "BLOB",
            lambda _num_j, named_j: f"jsonb({sql_quote(named_j)})",
        )
        print(f"Populated in {time.perf_counter() - t_pop:.2f}s")

        size_obuf_raw = os.path.getsize(db_obuf_raw)
        size_obuf_f0 = os.path.getsize(db_obuf_f0)
        size_obuf_split = os.path.getsize(db_obuf_split)
        size_json = os.path.getsize(db_json)
        size_jsonb = os.path.getsize(db_jsonb)

        avg_bytes_obuf_raw = float(
            run_sqlite(sqlite3_bin, db_obuf_raw, ext_path, "SELECT avg(length(payload)) FROM events;")
        )
        avg_bytes_obuf_f0 = float(
            run_sqlite(sqlite3_bin, db_obuf_f0, ext_path, "SELECT avg(length(payload)) FROM events;")
        )
        avg_bytes_obuf_split = float(
            run_sqlite(sqlite3_bin, db_obuf_split, ext_path, "SELECT avg(length(payload)) FROM events;")
        )
        schema_bytes_obuf_split = int(
            run_sqlite(sqlite3_bin, db_obuf_split, ext_path, "SELECT length(meta) FROM schemas WHERE id = 1;")
        )
        avg_bytes_json = float(
            run_sqlite(sqlite3_bin, db_json, ext_path, "SELECT avg(length(payload)) FROM events;")
        )
        avg_bytes_jsonb = float(
            run_sqlite(sqlite3_bin, db_jsonb, ext_path, "SELECT avg(length(payload)) FROM events;")
        )

        print(f"Benchmarking WHERE filter ({RUNS} runs, median)...")
        t_obuf_num, _, c1 = bench_query(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, '9.3') = 'FRA';",
            RUNS,
        )
        t_obuf_var, _, c2 = bench_query(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, 9, 3) = 'FRA';",
            RUNS,
        )
        t_obuf_f0, _, c3 = bench_query(
            sqlite3_bin,
            db_obuf_f0,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, 'location.city') = 'FRA';",
            RUNS,
        )
        t_obuf_split, _, c_split = bench_query(
            sqlite3_bin,
            db_obuf_split,
            ext_path,
            "SELECT count(*) FROM events e JOIN schemas s ON s.id = e.schema_id WHERE omnibuf_get_text(e.payload, 'location.city', s.meta) = 'FRA';",
            RUNS,
        )
        t_jsonb, _, c4 = bench_query(
            sqlite3_bin,
            db_jsonb,
            ext_path,
            "SELECT count(*) FROM events WHERE jsonb_extract(payload, '$.location.city') = 'FRA';",
            RUNS,
        )
        t_json, _, c5 = bench_query(
            sqlite3_bin,
            db_json,
            ext_path,
            "SELECT count(*) FROM events WHERE json_extract(payload, '$.location.city') = 'FRA';",
            RUNS,
        )

        expected = str(ROWS // 10)
        assert c1 == expected and c2 == expected and c3 == expected and c_split == expected and c4 == expected and c5 == expected, (
            f"Count mismatch: {c1}, {c2}, {c3}, {c_split}, {c4}, {c5} (expected {expected})"
        )

        print(f"Benchmarking GROUP BY city ({RUNS} runs, median)...")
        g_obuf_num, _, g1 = bench_query(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "SELECT omnibuf_get_text(payload, '9.3') AS city, count(*) FROM events GROUP BY 1 ORDER BY 1;",
            RUNS,
        )
        g_obuf_f0, _, g2 = bench_query(
            sqlite3_bin,
            db_obuf_f0,
            ext_path,
            "SELECT omnibuf_get_text(payload, 'location.city') AS city, count(*) FROM events GROUP BY 1 ORDER BY 1;",
            RUNS,
        )
        g_obuf_split, _, g_split = bench_query(
            sqlite3_bin,
            db_obuf_split,
            ext_path,
            "SELECT omnibuf_get_text(e.payload, 'location.city', s.meta) AS city, count(*) FROM events e JOIN schemas s ON s.id = e.schema_id GROUP BY 1 ORDER BY 1;",
            RUNS,
        )
        g_jsonb, _, g3 = bench_query(
            sqlite3_bin,
            db_jsonb,
            ext_path,
            "SELECT jsonb_extract(payload, '$.location.city') AS city, count(*) FROM events GROUP BY 1 ORDER BY 1;",
            RUNS,
        )
        g_json, _, g4 = bench_query(
            sqlite3_bin,
            db_json,
            ext_path,
            "SELECT json_extract(payload, '$.location.city') AS city, count(*) FROM events GROUP BY 1 ORDER BY 1;",
            RUNS,
        )
        assert g1 == g2 == g_split == g3 == g4, f"GROUP BY mismatch:\n{g1}\nvs\n{g_split}\nvs\n{g4}"

        print(f"Benchmarking expression index scan ({RUNS} runs, median)...")
        run_sqlite(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "CREATE INDEX idx_city ON events(omnibuf_get_text(payload, '9.3')); ANALYZE;",
        )
        run_sqlite(
            sqlite3_bin,
            db_jsonb,
            ext_path,
            "CREATE INDEX idx_city ON events(jsonb_extract(payload, '$.location.city')); ANALYZE;",
        )
        run_sqlite(
            sqlite3_bin,
            db_json,
            ext_path,
            "CREATE INDEX idx_city ON events(json_extract(payload, '$.location.city')); ANALYZE;",
        )

        i_obuf, _, ic1 = bench_query(
            sqlite3_bin,
            db_obuf_raw,
            ext_path,
            "SELECT count(*) FROM events WHERE omnibuf_get_text(payload, '9.3') = 'FRA';",
            RUNS,
        )
        i_jsonb, _, ic2 = bench_query(
            sqlite3_bin,
            db_jsonb,
            ext_path,
            "SELECT count(*) FROM events WHERE jsonb_extract(payload, '$.location.city') = 'FRA';",
            RUNS,
        )
        i_json, _, ic3 = bench_query(
            sqlite3_bin,
            db_json,
            ext_path,
            "SELECT count(*) FROM events WHERE json_extract(payload, '$.location.city') = 'FRA';",
            RUNS,
        )
        assert ic1 == expected and ic2 == expected and ic3 == expected

        results = {
            "meta": {
                "rows": ROWS,
                "runs": RUNS,
                "payload": "11-field PeerUpdate",
                "sqlite_version": sqlite_ver,
                "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
                "extension_bytes": os.path.getsize(ext_path),
            },
            "storage": {
                "omnibuf_raw": {"db_bytes": size_obuf_raw, "avg_payload_bytes": round(avg_bytes_obuf_raw, 2)},
                "omnibuf_field0": {"db_bytes": size_obuf_f0, "avg_payload_bytes": round(avg_bytes_obuf_f0, 2)},
                "omnibuf_split": {
                    "db_bytes": size_obuf_split,
                    "avg_payload_bytes": round(avg_bytes_obuf_split, 2),
                    "schema_bytes": schema_bytes_obuf_split,
                },
                "sqlite_json": {"db_bytes": size_json, "avg_payload_bytes": round(avg_bytes_json, 2)},
                "sqlite_jsonb": {"db_bytes": size_jsonb, "avg_payload_bytes": round(avg_bytes_jsonb, 2)},
            },
            "queries_median_ms": {
                "where_omnibuf_dot_path": round(t_obuf_num, 2),
                "where_omnibuf_variadic_int": round(t_obuf_var, 2),
                "where_omnibuf_field0_named": round(t_obuf_f0, 2),
                "where_omnibuf_split_named": round(t_obuf_split, 2),
                "where_sqlite_jsonb_extract": round(t_jsonb, 2),
                "where_sqlite_json_extract": round(t_json, 2),
                "group_by_omnibuf_dot_path": round(g_obuf_num, 2),
                "group_by_omnibuf_field0_named": round(g_obuf_f0, 2),
                "group_by_omnibuf_split_named": round(g_obuf_split, 2),
                "group_by_sqlite_jsonb_extract": round(g_jsonb, 2),
                "group_by_sqlite_json_extract": round(g_json, 2),
                "index_omnibuf_dot_path": round(i_obuf, 2),
                "index_sqlite_jsonb_extract": round(i_jsonb, 2),
                "index_sqlite_json_extract": round(i_json, 2),
            },
        }

        out_path = ROOT / "testdata" / "benchmarks.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(results, indent=2))
        print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
