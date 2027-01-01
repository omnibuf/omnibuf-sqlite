#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="${1:-$ROOT_DIR/build}"

if [[ -n "${SQLITE3_BIN:-}" ]]; then
  SQLITE3="$SQLITE3_BIN"
elif [[ -x "/opt/homebrew/opt/sqlite/bin/sqlite3" ]]; then
  SQLITE3="/opt/homebrew/opt/sqlite/bin/sqlite3"
else
  SQLITE3="$(command -v sqlite3)"
fi

if [[ -f "$BUILD_DIR/omnibuf.dylib" ]]; then
  EXT_PATH="$BUILD_DIR/omnibuf.dylib"
elif [[ -f "$BUILD_DIR/omnibuf.so" ]]; then
  EXT_PATH="$BUILD_DIR/omnibuf.so"
elif [[ -f "$BUILD_DIR/omnibuf.dll" ]]; then
  EXT_PATH="$BUILD_DIR/omnibuf.dll"
else
  echo "ERROR: compiled omnibuf extension not found in $BUILD_DIR" >&2
  exit 1
fi

echo "Testing $EXT_PATH with $SQLITE3 ($("$SQLITE3" --version))"

run_sql() {
  "$SQLITE3" -bail ":memory:" ".load $EXT_PATH" "$1"
}

assert_eq() {
  local label="$1"
  local actual="$2"
  local expected="$3"
  if [[ "$actual" != "$expected" ]]; then
    echo "FAIL [$label]: expected '$expected', got '$actual'" >&2
    exit 1
  fi
  echo "PASS [$label]"
}

assert_fails() {
  local label="$1"
  local sql="$2"
  if "$SQLITE3" -bail ":memory:" ".load $EXT_PATH" "$sql" >/dev/null 2>&1; then
    echo "FAIL [$label]: expected SQL error, but succeeded" >&2
    exit 1
  fi
  echo "PASS [$label] (rejected as expected)"
}

# 1. Validation & NULL semantics
assert_eq "valid_empty_blob" "$(run_sql "SELECT omnibuf_valid(X'');")" "1"
assert_eq "valid_null" "$(run_sql "SELECT omnibuf_valid(NULL) IS NULL;")" "1"
assert_eq "valid_non_blob" "$(run_sql "SELECT omnibuf_valid('not a blob');")" "0"
assert_eq "to_json_null" "$(run_sql "SELECT omnibuf_to_json(NULL) IS NULL;")" "1"
assert_eq "from_json_null" "$(run_sql "SELECT omnibuf_from_json(NULL) IS NULL;")" "1"
assert_eq "schema_null" "$(run_sql "SELECT omnibuf_schema(NULL) IS NULL;")" "1"

# 2. JSON encode/decode, Field #0, numeric + named + variadic paths
OUT=$(run_sql "
WITH doc AS (
  SELECT omnibuf_from_json('{\"asn\":64512,\"rssi\":-62,\"active\":true,\"dropped\":false,\"score\":98.5,\"raw\":\"base64:AQID\",\"skip\":null,\"field_9\":{\"field_3\":\"FRA\",\"region\":\"eu\"},\"nums\":[1,-2,3],\"floats\":[1,2.5]}') AS p
)
SELECT
  omnibuf_valid(p),
  omnibuf_get_uint(p, 'asn'),
  omnibuf_get_uint(p, 1),
  omnibuf_get_int(p, 'rssi'),
  omnibuf_get_bool(p, 'active'),
  omnibuf_get_bool(p, 'dropped'),
  omnibuf_get_float(p, 'score'),
  hex(omnibuf_get_bytes(p, 'raw')),
  omnibuf_get_text(p, '9.3'),
  omnibuf_get_text(p, 9, 3),
  omnibuf_get_text(p, '9.region'),
  omnibuf_get_text(p, 'field_9.region'),
  omnibuf_get_text(omnibuf_get_submsg(p, 9), 3),
  omnibuf_wire_type(p, 'asn'),
  omnibuf_wire_type(p, 'rssi'),
  omnibuf_wire_type(p, 'active'),
  omnibuf_wire_type(p, 'score'),
  omnibuf_wire_type(p, 'raw'),
  omnibuf_wire_type(p, '9'),
  omnibuf_wire_type(p, 'nums'),
  omnibuf_wire_type(p, 'missing') IS NULL
FROM doc;
")
assert_eq "extractors_and_wire_types" "$OUT" "1|64512|64512|-62|1|0|98.5|010203|FRA|FRA|eu|eu|FRA|uint|sint|bool|float64|bytes|submsg|array|1"

# 3. omnibuf_from_json with self_describing=0 omits Field #0
OUT=$(run_sql "
WITH doc AS (SELECT omnibuf_from_json('{\"city\":\"BER\"}', 0) AS p)
SELECT omnibuf_valid(p), omnibuf_schema(p) IS NULL, omnibuf_get_text(p, '1'), omnibuf_to_json(p) FROM doc;
")
assert_eq "from_json_no_field0" "$OUT" '1|1|BER|{"field_1":"BER"}'

# 4. omnibuf_schema extracts Field #0 JSON
OUT=$(run_sql "
WITH doc AS (SELECT omnibuf_from_json('{\"peer\":\"rtr01\",\"location\":{\"city\":\"FRA\"}}') AS p)
SELECT json_extract(omnibuf_schema(p), '$.fields.1'),
       json_extract(omnibuf_schema(p), '$.children.2.fields.1')
FROM doc;
")
assert_eq "schema_extraction" "$OUT" "peer|city"

# 5. In-place wire splicing (uint, int, float, text, bytes, bool, clear)
OUT=$(run_sql "
WITH base AS (SELECT omnibuf_from_json('{\"a\":1,\"b\":-5,\"c\":1.5,\"d\":\"old\",\"e\":\"base64:AA==\",\"f\":false}') AS p),
     spliced AS (
       SELECT omnibuf_splice_clear(
         omnibuf_splice_bool(
           omnibuf_splice_bytes(
             omnibuf_splice_text(
               omnibuf_splice_float(
                 omnibuf_splice_int(
                   omnibuf_splice_uint(p, 1, 999),
                   'b', -42),
                 3, 3.25),
               'd', 'new'),
             5, X'CAFE'),
           6, 1),
         2) AS p2,
         omnibuf_splice_uint(p, 50000, 777) AS p_hi
       FROM base
     )
SELECT
  omnibuf_valid(p2),
  omnibuf_get_uint(p2, 'a'),
  omnibuf_get_int(p2, 'b') IS NULL,
  omnibuf_get_float(p2, 'c'),
  omnibuf_get_text(p2, 'd'),
  hex(omnibuf_get_bytes(p2, 'e')),
  omnibuf_get_bool(p2, 'f'),
  omnibuf_get_uint(p_hi, 50000)
FROM spliced;
")
assert_eq "wire_splicing" "$OUT" "1|999|1|3.25|new|CAFE|1|777"

# 6. Generated columns + secondary index + EXPLAIN QUERY PLAN verification
PLAN_AND_RESULT=$(run_sql "
CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  payload BLOB NOT NULL CHECK (omnibuf_valid(payload)),
  city TEXT GENERATED ALWAYS AS (omnibuf_get_text(payload, '9.3')) VIRTUAL
);
CREATE INDEX idx_events_city ON events(city);
INSERT INTO events(payload) VALUES
  (omnibuf_from_json('{\"field_9\":{\"field_3\":\"FRA\"},\"id\":1}')),
  (omnibuf_from_json('{\"field_9\":{\"field_3\":\"NYC\"},\"id\":2}')),
  (omnibuf_from_json('{\"field_9\":{\"field_3\":\"FRA\"},\"id\":3}'));
EXPLAIN QUERY PLAN SELECT count(*) FROM events WHERE city = 'FRA';
SELECT count(*) FROM events WHERE city = 'FRA';
")
echo "$PLAN_AND_RESULT" | grep -Eq "USING (COVERING )?INDEX idx_events_city" || {
  echo "FAIL [generated_column_index]: expected idx_events_city in query plan, got: $PLAN_AND_RESULT" >&2
  exit 1
}
LAST_LINE="$(echo "$PLAN_AND_RESULT" | tail -n 1)"
assert_eq "generated_column_index_count" "$LAST_LINE" "2"

# Expression index verification
EXPR_PLAN=$(run_sql "
CREATE TABLE raw_events (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);
CREATE INDEX idx_raw_city ON raw_events(omnibuf_get_text(payload, '9.3'));
INSERT INTO raw_events(payload) VALUES
  (omnibuf_from_json('{\"field_9\":{\"field_3\":\"FRA\"}}')),
  (omnibuf_from_json('{\"field_9\":{\"field_3\":\"NYC\"}}'));
EXPLAIN QUERY PLAN SELECT id FROM raw_events WHERE omnibuf_get_text(payload, '9.3') = 'FRA';
SELECT id FROM raw_events WHERE omnibuf_get_text(payload, '9.3') = 'FRA';
")
echo "$EXPR_PLAN" | grep -Eq "USING (COVERING )?INDEX idx_raw_city" || {
  echo "FAIL [expression_index]: expected idx_raw_city in query plan, got: $EXPR_PLAN" >&2
  exit 1
}
assert_eq "expression_index_result" "$(echo "$EXPR_PLAN" | tail -n 1)" "1"

# CHECK constraint rejects corrupt payload on INSERT
assert_fails "check_constraint_rejects_corrupt" "
CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  payload BLOB NOT NULL CHECK (omnibuf_valid(payload))
);
INSERT INTO events(payload) VALUES (X'000102');
"

# 7. Eponymous virtual table omnibuf_each (message, nested submsg, array, map, correlated join)
EACH_MSG=$(run_sql "
SELECT field_num, name, wire_type, value
FROM omnibuf_each(omnibuf_from_json('{\"asn\":64512,\"tags\":[\"eu\",\"edge\"],\"loc\":{\"city\":\"FRA\"}}'))
ORDER BY field_num;
")
assert_eq "each_message" "$EACH_MSG" '1|asn|uint|64512
2|tags|array|["eu","edge"]
3|loc|submsg|{"city":"FRA"}'

EACH_ARR=$(run_sql "
SELECT field_num, name IS NULL, wire_type, value
FROM omnibuf_each(omnibuf_from_json('{\"tags\":[\"eu\",\"edge\"]}'), 'tags');
")
assert_eq "each_array" "$EACH_ARR" "0|1|string|eu
1|1|string|edge"

EACH_SUB=$(run_sql "
SELECT field_num, name, wire_type, value
FROM omnibuf_each(omnibuf_from_json('{\"loc\":{\"city\":\"FRA\",\"pop\":12}}'), 'loc');
")
assert_eq "each_submsg" "$EACH_SUB" "1|city|string|FRA
2|pop|uint|12"

# Real WireMap packet (tag field 1 WireMap = (1<<4)|14 = 30 -> 1B varint (30<<1)|1 = 0x3D,
# len=14 -> 0x1D, key_wt=10(0x0A), val_wt=0(0x00), count=2(0x05),
# "a"(len1=0x03,'a'=0x61)->val 10(0x15), "b"(len1=0x03,'b'=0x62)->val 20(0x29))
# Body bytes: 0A 00 05 03 61 15 03 62 29 -> 9 bytes -> varint(9) = (9<<1)|1 = 0x13
EACH_MAP=$(run_sql "
SELECT field_num IS NULL, name, wire_type, value
FROM omnibuf_each(X'3D130A0005036115036229', '1');
")
assert_eq "each_map" "$EACH_MAP" "1|a|uint|10
1|b|uint|20"

# Correlated join with omnibuf_each
EACH_JOIN=$(run_sql "
CREATE TABLE t(id INTEGER, p BLOB);
INSERT INTO t VALUES
  (1, omnibuf_from_json('{\"tags\":[\"a\",\"b\"]}')),
  (2, omnibuf_from_json('{\"tags\":[\"b\",\"c\"]}'));
SELECT e.value, count(*) FROM t, omnibuf_each(t.p, 'tags') AS e GROUP BY e.value ORDER BY e.value;
")
assert_eq "each_correlated_join" "$EACH_JOIN" "a|1
b|2
c|1"

# 8. Hostile / corrupt wire vectors
# Invalid UTF-8 string: tag (1<<4)|10=26 -> 0x35, len 2 -> 0x05, bytes FFFE
assert_eq "corrupt_utf8_valid" "$(run_sql "SELECT omnibuf_valid(X'3505FFFE');")" "0"
assert_fails "corrupt_utf8_get_text" "SELECT omnibuf_get_text(X'3505FFFE', 1);"
assert_fails "corrupt_utf8_to_json" "SELECT omnibuf_to_json(X'3505FFFE');"

# Truncated 9-byte varint
assert_eq "corrupt_trunc_varint_valid" "$(run_sql "SELECT omnibuf_valid(X'000102');")" "0"
assert_fails "corrupt_trunc_varint_get" "SELECT omnibuf_get_uint(X'000102', 1);"

# Invalid Field #0 wire type: tag (0<<4)|0 = 0 -> 0x01, val 1 -> 0x03
assert_eq "corrupt_field0_wt_valid" "$(run_sql "SELECT omnibuf_valid(X'0103');")" "0"
assert_fails "corrupt_field0_schema" "SELECT omnibuf_schema(X'0103');"

# Depth > 32: 34 nested WireSubMsg (tag (1<<4)|12 = 28 -> 0x39)
DEEP_HEX=$(python3 -c '
b = b""
for _ in range(34):
    l = len(b)
    assert l < 128
    b = bytes([0x39, (l << 1) | 1]) + b
print(b.hex().upper())
')
assert_eq "corrupt_depth_gt_32" "$(run_sql "SELECT omnibuf_valid(X'$DEEP_HEX');")" "0"

# uint64 > INT64_MAX overflow rejected cleanly by omnibuf_get_uint
# tag (1<<4)|0 = 16 -> 0x21; 9-byte varint 0x00 + little-endian 0x8000000000000000
assert_fails "uint64_overflow" "SELECT omnibuf_get_uint(X'21000000000000000080', 1);"

# Invalid JSON / non-object roots rejected
assert_fails "from_json_array_root" "SELECT omnibuf_from_json('[1,2]');"
assert_fails "from_json_invalid_syntax" "SELECT omnibuf_from_json('{bad');"

# 8b. Multi-row Field #0 schema cache rotation + dynamic/variadic path safety
MULTI_SCHEMA_OUT=$(run_sql "
CREATE TABLE mixed (id INTEGER PRIMARY KEY, p BLOB NOT NULL, step1 INTEGER, step2 INTEGER, dyn_path TEXT);
INSERT INTO mixed VALUES
  (1, omnibuf_from_json('{\"a\":1,\"location\":{\"city\":\"FRA\"}}', 1), 2, 1, 'location.city'),
  (2, omnibuf_from_json('{\"x\":1,\"y\":2,\"location\":{\"region\":\"us\",\"city\":\"IAD\"}}', 1), 3, 2, 'location.city'),
  (3, omnibuf_from_json('{\"location\":{\"city\":\"SJC\"}}', 1), 1, 1, 'location.city'),
  (4, omnibuf_from_json('{\"k1\":1,\"k2\":2,\"k3\":3,\"location\":{\"a\":1,\"b\":2,\"city\":\"NRT\"}}', 1), 4, 3, 'location.city'),
  (5, omnibuf_from_json('{\"z\":9,\"location\":{\"city\":\"SIN\"}}', 1), 2, 1, 'location.city'),
  (6, omnibuf_from_json('{\"a\":1,\"location\":{\"city\":\"AMS\"}}', 1), 2, 1, '2.1');
SELECT group_concat(omnibuf_get_text(p, 'location.city'), ','),
       group_concat(omnibuf_get_text(p, 'location', 'city'), ','),
       group_concat(omnibuf_get_text(p, step1, step2), ','),
       group_concat(omnibuf_get_text(p, dyn_path), ','),
       group_concat(omnibuf_get_text(p, 2, step2), ',')
FROM (SELECT * FROM mixed ORDER BY id);
")
assert_eq "multi_schema_and_dynamic_paths" "$MULTI_SCHEMA_OUT" "FRA,IAD,SJC,NRT,SIN,AMS|FRA,IAD,SJC,NRT,SIN,AMS|FRA,IAD,SJC,NRT,SIN,AMS|FRA,IAD,SJC,NRT,SIN,AMS|FRA,SIN,AMS"

# 9. External Field #0 schema split/strip/attach & 3-arg / 2-arg overloads
assert_eq "extract_schema_null" "$(run_sql "SELECT omnibuf_extract_schema(NULL) IS NULL;")" "1"
assert_eq "strip_schema_null" "$(run_sql "SELECT omnibuf_strip_schema(NULL) IS NULL;")" "1"
assert_eq "attach_schema_null_payload" "$(run_sql "SELECT omnibuf_attach_schema(NULL, X'') IS NULL;")" "1"
assert_eq "extract_schema_none" "$(run_sql "SELECT omnibuf_extract_schema(omnibuf_from_json('{\"a\":1}', 0)) IS NULL;")" "1"
assert_eq "extract_schema_empty" "$(run_sql "SELECT omnibuf_extract_schema(X'') IS NULL;")" "1"

SPLIT_OUT=$(run_sql "
WITH base AS (
  SELECT omnibuf_from_json('{\"asn\":64512,\"rssi\":-62,\"active\":true,\"score\":98.5,\"raw\":\"base64:AQID\",\"location\":{\"region\":\"eu\",\"city\":\"FRA\"}}', 1) AS full
),
split AS (
  SELECT full,
         omnibuf_extract_schema(full) AS meta,
         omnibuf_strip_schema(full) AS body
  FROM base
)
SELECT
  length(body) < length(full),
  omnibuf_extract_schema(body) IS NULL,
  hex(omnibuf_attach_schema(body, meta)) = hex(full),
  hex(omnibuf_attach_schema(body, NULL)) = hex(body),
  hex(omnibuf_attach_schema(body, X'')) = hex(body),
  hex(omnibuf_attach_schema(full, meta)) = hex(full),
  omnibuf_get_uint(body, 'asn', meta),
  omnibuf_get_int(body, 'rssi', meta),
  omnibuf_get_bool(body, 'active', meta),
  omnibuf_get_float(body, 'score', meta),
  hex(omnibuf_get_bytes(body, 'raw', meta)),
  omnibuf_get_text(body, 'location.city', meta),
  omnibuf_get_text(omnibuf_get_submsg(body, 'location', meta), 2),
  omnibuf_wire_type(body, 'location.city', meta),
  omnibuf_to_json(body, meta) = omnibuf_to_json(full),
  omnibuf_to_json(full, NULL) = omnibuf_to_json(full),
  omnibuf_to_json(full, X'') = omnibuf_to_json(full)
FROM split;
")
assert_eq "split_strip_attach_and_all_getters" "$SPLIT_OUT" "1|1|1|1|1|1|64512|-62|1|98.5|010203|FRA|FRA|string|1|1|1"

# Multi-schema normalized JOIN (5 distinct schemas mapping location.city to different field numbers)
# + constant scalar subquery external schema + LEFT JOIN NULL schema fallback
NORM_OUT=$(run_sql "
CREATE TABLE schemas (id INTEGER PRIMARY KEY, meta BLOB NOT NULL);
CREATE TABLE events (id INTEGER PRIMARY KEY, schema_id INTEGER, payload BLOB NOT NULL);
INSERT INTO schemas VALUES
  (1, omnibuf_extract_schema(omnibuf_from_json('{\"a\":1,\"location\":{\"city\":\"FRA\"}}', 1))),
  (2, omnibuf_extract_schema(omnibuf_from_json('{\"x\":1,\"y\":2,\"location\":{\"region\":\"us\",\"city\":\"IAD\"}}', 1))),
  (3, omnibuf_extract_schema(omnibuf_from_json('{\"location\":{\"city\":\"SJC\"}}', 1))),
  (4, omnibuf_extract_schema(omnibuf_from_json('{\"k1\":1,\"k2\":2,\"k3\":3,\"location\":{\"a\":1,\"b\":2,\"city\":\"NRT\"}}', 1))),
  (5, omnibuf_extract_schema(omnibuf_from_json('{\"z\":9,\"location\":{\"city\":\"SIN\"}}', 1)));
INSERT INTO events VALUES
  (1, 1, omnibuf_strip_schema(omnibuf_from_json('{\"a\":1,\"location\":{\"city\":\"FRA\"}}', 1))),
  (2, 2, omnibuf_strip_schema(omnibuf_from_json('{\"x\":1,\"y\":2,\"location\":{\"region\":\"us\",\"city\":\"IAD\"}}', 1))),
  (3, 3, omnibuf_strip_schema(omnibuf_from_json('{\"location\":{\"city\":\"SJC\"}}', 1))),
  (4, 4, omnibuf_strip_schema(omnibuf_from_json('{\"k1\":1,\"k2\":2,\"k3\":3,\"location\":{\"a\":1,\"b\":2,\"city\":\"NRT\"}}', 1))),
  (5, 5, omnibuf_strip_schema(omnibuf_from_json('{\"z\":9,\"location\":{\"city\":\"SIN\"}}', 1))),
  (6, 1, omnibuf_strip_schema(omnibuf_from_json('{\"a\":2,\"location\":{\"city\":\"AMS\"}}', 1))),
  (7, 99, omnibuf_from_json('{\"location\":{\"city\":\"INLINE_OK\"}}', 1)),
  (8, 99, omnibuf_strip_schema(omnibuf_from_json('{\"location\":{\"city\":\"MISSING\"}}', 1)));

SELECT
  (SELECT group_concat(city, ',') FROM (
     SELECT omnibuf_get_text(e.payload, 'location.city', s.meta) AS city
     FROM events e JOIN schemas s ON s.id = e.schema_id ORDER BY e.id)),
  (SELECT group_concat(city, ',') FROM (
     SELECT omnibuf_get_text(payload, 'location.city', (SELECT meta FROM schemas WHERE id = 1)) AS city
     FROM events WHERE schema_id = 1 ORDER BY id)),
  (SELECT group_concat(city, ',') FROM (
     SELECT COALESCE(omnibuf_get_text(e.payload, 'location.city', s.meta), 'NULL') AS city
     FROM events e LEFT JOIN schemas s ON s.id = e.schema_id ORDER BY e.id)),
  (SELECT omnibuf_to_json(e.payload, s.meta) FROM events e JOIN schemas s ON s.id = e.schema_id WHERE e.id = 2);
")
assert_eq "normalized_multi_schema_join" "$NORM_OUT" 'FRA,IAD,SJC,NRT,SIN,AMS|FRA,AMS|FRA,IAD,SJC,NRT,SIN,AMS,INLINE_OK,NULL|{"location":{"city":"IAD","region":"us"},"x":1,"y":2}'

# Inline Field #0 overrides external schema in both omnibuf_get_text and omnibuf_to_json
OVERRIDE_OUT=$(run_sql "
WITH ext AS (
  SELECT omnibuf_extract_schema(omnibuf_from_json('{\"city\":\"EXT\",\"region\":\"eu\"}', 1)) AS s
),
pkt AS (
  SELECT omnibuf_from_json('{\"legacy\":\"OLD\",\"region\":\"eu\",\"city\":\"INLINE\"}', 1) AS p
)
SELECT
  omnibuf_get_text(pkt.p, 'city', ext.s),
  omnibuf_get_text(pkt.p, 'legacy', ext.s),
  omnibuf_get_text(pkt.p, 'region', ext.s),
  omnibuf_to_json(pkt.p, ext.s)
FROM ext, pkt;
")
assert_eq "inline_field0_overrides_external_schema" "$OVERRIDE_OUT" 'INLINE|OLD|eu|{"city":"INLINE","legacy":"OLD","region":"eu"}'

# Corrupt / non-Field-#0 external schema rejection
assert_fails "attach_rejects_non_field0_schema" "SELECT omnibuf_attach_schema(omnibuf_from_json('{\"a\":1}', 0), omnibuf_from_json('{\"a\":1}', 0));"
assert_fails "attach_rejects_bad_f0_wt" "SELECT omnibuf_attach_schema(X'', X'0103');"
assert_fails "attach_rejects_non_blob_schema" "SELECT omnibuf_attach_schema(X'', 'not-a-blob');"
assert_fails "attach_rejects_corrupt_payload_with_null_schema" "SELECT omnibuf_attach_schema(X'000102', NULL);"
assert_fails "get_text_rejects_non_field0_schema" "SELECT omnibuf_get_text(omnibuf_from_json('{\"a\":1}', 0), 'a', omnibuf_from_json('{\"a\":1}', 0));"
assert_fails "get_uint_numeric_rejects_non_field0_schema" "SELECT omnibuf_get_uint(omnibuf_from_json('{\"a\":1}', 0), '1', omnibuf_from_json('{\"a\":1}', 0));"
assert_fails "get_text_rejects_corrupt_schema" "SELECT omnibuf_get_text(omnibuf_from_json('{\"a\":1}', 0), 'a', X'191535');"
assert_fails "to_json_rejects_non_field0_schema" "SELECT omnibuf_to_json(omnibuf_from_json('{\"a\":1}', 0), omnibuf_from_json('{\"a\":1}', 0));"
assert_fails "to_json_rejects_non_blob_schema" "SELECT omnibuf_to_json(omnibuf_from_json('{\"a\":1}', 0), 'bad');"
assert_fails "extract_schema_rejects_corrupt" "SELECT omnibuf_extract_schema(X'0103');"
assert_fails "strip_schema_rejects_corrupt" "SELECT omnibuf_strip_schema(X'0103');"

# 10. Interop with /opt/homebrew/bin/omnibuf CLI if installed
if [[ -x "/opt/homebrew/bin/omnibuf" ]] || command -v omnibuf >/dev/null 2>&1; then
  OMNIBUF_CLI="$(command -v omnibuf || echo /opt/homebrew/bin/omnibuf)"
  CLI_HEX=$(echo '{"peer_id":"rtr-fra-01","asn":64512,"location":{"city":"FRA","country":"DE"},"latency_ms":4.25}' | "$OMNIBUF_CLI" encode | xxd -p -c 10000 | tr 'a-f' 'A-F')
  CLI_OUT=$(run_sql "
  WITH pkt AS (SELECT X'$CLI_HEX' AS p)
  SELECT omnibuf_valid(p),
         omnibuf_get_text(p, 'peer_id'),
         omnibuf_get_uint(p, 'asn'),
         omnibuf_get_text(p, 'location.city'),
         omnibuf_get_float(p, 'latency_ms')
  FROM pkt;
  ")
  assert_eq "omnibuf_cli_interop" "$CLI_OUT" "1|rtr-fra-01|64512|FRA|4.25"

  # Reverse direction: encode in SQLite, decode with omnibuf CLI
  SQL_HEX=$(run_sql "SELECT hex(omnibuf_from_json('{\"service\":\"edge\",\"port\":443,\"nested\":{\"ok\":true}}'));")
  CLI_DEC=$(echo "$SQL_HEX" | xxd -r -p | "$OMNIBUF_CLI" decode --compact)
  assert_eq "sqlite_to_omnibuf_cli" "$CLI_DEC" '{"nested":{"ok":true},"port":443,"service":"edge"}'
fi

echo "ALL SQL E2E TESTS PASSED"
