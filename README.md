# omnibuf-sqlite

[![CI](https://github.com/omnibuf/omnibuf-sqlite/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/omnibuf/omnibuf-sqlite/actions/workflows/ci.yml?query=branch%3Amain)
[![OmniBuf Spec: v1](https://img.shields.io/badge/OmniBuf%20Spec-v1-FF4F18)](https://omnibuf.com/spec/v1)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Website](https://img.shields.io/badge/website-omnibuf.com-111111?style=flat&labelColor=111111&color=D4FF33)](https://omnibuf.com/tooling/databases)

Loadable SQLite extension (`omnibuf.dylib` / `omnibuf.so` / `omnibuf.dll`) for [OmniBuf Wire Specification v1](https://omnibuf.com/spec/v1). Built in C++20 on top of the header-only `omnibuf-cpp` runtime with zero `libsqlite3` link dependency (`SQLITE_EXTENSION_INIT1` / `SQLITE_EXTENSION_INIT2`).

## Build

Requires a C++20 compiler, CMake 3.24+, and SQLite development headers (`sqlite3ext.h`). CMake auto-detects a sibling `../omnibuf-cpp` checkout or fetches `omnibuf-cpp` `v0.1.12` via `FetchContent`.

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Pass `-DOMNIBUF_CPP_DIR=/path/to/omnibuf-cpp` or `-DSQLITE3_INCLUDE_DIR=/path/to/include` to override auto-detection.

## Load

```sql
.load ./build/omnibuf
```

Python `sqlite3`:

```python
import sqlite3

conn = sqlite3.connect(":memory:")
conn.enable_load_extension(True)
conn.load_extension("./build/omnibuf")
```

## Quick example

All scalar functions carry `SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS`, so SQLite accepts them in `CHECK` constraints, `GENERATED ALWAYS AS` columns, and expression indexes.

```sql
CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  payload BLOB NOT NULL CHECK (omnibuf_valid(payload)),
  city TEXT GENERATED ALWAYS AS (omnibuf_get_text(payload, '9.3')) VIRTUAL
);
CREATE INDEX idx_events_city ON events(city);

INSERT INTO events(payload) VALUES
  (omnibuf_from_json('{"field_9":{"field_3":"FRA"},"asn":64512}')),
  (omnibuf_from_json('{"field_9":{"field_3":"NYC"},"asn":64513}'));

SELECT id, city, omnibuf_get_uint(payload, 'asn')
FROM events
WHERE city = 'FRA';
```

## SQL functions

### Validation, JSON, and schema

| Function | Returns | Behavior |
| --- | --- | --- |
| `omnibuf_valid(payload)` | `INTEGER` (`0`/`1`) | Full v1 structural, UTF-8, depth (`<= 32`), and Field #0 validation. Never throws on corrupt bytes. Returns `NULL` on SQL `NULL`. |
| `omnibuf_to_json(payload)` | `TEXT` | Blind decode (`decode_blind_json`). Uses Field #0 names when present, else `field_<N>`. |
| `omnibuf_from_json(json[, self_describing])` | `BLOB` | Encodes a JSON object into OmniBuf v1 wire bytes. Prepends Field #0 by default; pass `0` as the second argument to omit it. Supports `field_<N>`, `"base64:..."` byte literals, and numeric array widening (`uint -> sint -> float64`). |
| `omnibuf_schema(payload)` | `TEXT` | Extracts merged Field #0 `SchemaMeta` as JSON (`{"type_name":..., "fields":..., "children":...}`), or `NULL` when Field #0 is absent. |

### Zero-decode path extractors

Path arguments accept dot-separated numeric paths (`'9.3'`), Field #0 field names (`'location.city'`), mixed paths (`'9.city'`), or variadic integer field numbers (`omnibuf_get_text(payload, 9, 3)`). Pure numeric paths skip Field #0 parsing and hop headers in O(1) per field.

| Function | Returns | Wire types |
| --- | --- | --- |
| `omnibuf_get_uint(payload, path...)` | `INTEGER` | `WireUint`, `WireFixed32`, `WireFixed64` (errors above `INT64_MAX`) |
| `omnibuf_get_int(payload, path...)` | `INTEGER` | `WireSint`, `WireSfixed32`, `WireSfixed64` |
| `omnibuf_get_float(payload, path...)` | `REAL` | `WireFloat32`, `WireFloat64` |
| `omnibuf_get_text(payload, path...)` | `TEXT` | `WireString` (UTF-8 validated) |
| `omnibuf_get_bytes(payload, path...)` | `BLOB` | `WireBytes` |
| `omnibuf_get_bool(payload, path...)` | `INTEGER` (`0`/`1`) | `WireBoolFalse`, `WireBoolTrue` |
| `omnibuf_get_submsg(payload, path...)` | `BLOB` | Raw nested `WireSubMsg` bytes (merges split segments) |
| `omnibuf_wire_type(payload, path...)` | `TEXT` | Wire type name (`uint`, `sint`, `bool`, `fixed32`, `fixed64`, `sfixed32`, `sfixed64`, `float32`, `float64`, `string`, `bytes`, `submsg`, `array`, `map`, `extended`) or `NULL` |

### In-place wire splicing

Top-level splicers validate the input packet, preserve untouched and unknown fields verbatim, deduplicate repeated tags, and append fields not yet present. `field_num` accepts an integer (`1..536870911`) or a Field #0 field name.

- `omnibuf_splice_uint(payload, field_num, val)`
- `omnibuf_splice_int(payload, field_num, val)`
- `omnibuf_splice_float(payload, field_num, val)`
- `omnibuf_splice_text(payload, field_num, val)`
- `omnibuf_splice_bytes(payload, field_num, val)`
- `omnibuf_splice_bool(payload, field_num, val)`
- `omnibuf_splice_clear(payload, field_num)`

### Virtual table `omnibuf_each(blob[, path])`

Eponymous-only table-valued function returning `(field_num INTEGER, name TEXT, wire_type TEXT, value ANY, raw_bytes BLOB)`:

- Messages emit merged fields with Field #0 names or `field_<N>`.
- Arrays emit 0-based indices in `field_num` and `NULL` in `name`.
- Maps emit keys in `name` and `NULL` in `field_num`.

```sql
SELECT field_num, name, wire_type, value
FROM omnibuf_each(payload, 'tags');
```

## Benchmarks

100,000 rows on Apple Silicon (`darwin-arm64`, SQLite 3.55.0), full-table scan filtering on nested `location.city = 'FRA'` (10% selectivity). Full JSON output lives in [testdata/benchmarks.json](./testdata/benchmarks.json).

| Format / Query | DB Size | Avg Payload | Median Query (ms) |
| --- | --- | --- | --- |
| `omnibuf_get_text(payload, '9.3')` (raw) | 11.4 MB | 102.1 B | 25.28 |
| `omnibuf_get_text(payload, 9, 3)` (raw) | 11.4 MB | 102.1 B | 25.84 |
| `sqlite_jsonb_extract` | 21.6 MB | 198.8 B | 33.52 |
| `sqlite_json_extract` | 26.9 MB | 245.3 B | 91.22 |
| `omnibuf_get_text(payload, 'location.city')` (Field #0) | 27.4 MB | 250.1 B | 137.35 |

## Testing

```bash
just test
just bench
```

## License

Apache-2.0
