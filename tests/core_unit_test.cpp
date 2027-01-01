#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <vector>

#include "omnibuf_core.hpp"

using namespace omnibuf_sqlite;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                                      \
  do {                                                                                   \
    if (!(cond)) {                                                                       \
      std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n";     \
      ++g_failures;                                                                      \
    }                                                                                    \
  } while (0)

std::vector<PathStep> parse_path(std::string_view p) {
  std::vector<PathStep> steps;
  auto res = append_path_string(p, steps);
  CHECK(res.ok());
  return steps;
}

void test_json_roundtrip_and_rules() {
  // 1. Named object with Field #0, nested object, arrays (uint, sint, float64), base64, null skip
  const std::string json =
      R"({"asn":64512,"rssi":-62,"active":true,"dropped":false,"score":98.5,"empty_null":null,)"
      R"("raw":"base64:AQIDBA==","field_9":{"field_3":"FRA","zone":"eu-central"},)"
      R"("u_arr":[1,2,3],"i_arr":[1,-2,3],"f_arr":[1,-2,3.5],"s_arr":["a","b"],)"
      R"("b_arr":["base64:AA==","base64:/w=="],"obj_arr":[{"k":1},{"k":2,"m":"hi"}]})";

  auto enc = encode_json_to_omnibuf(json, true);
  CHECK(enc.ok());
  CHECK(omnibuf::validate_message_bytes(enc.value(), 0).ok());

  // Verify Field #0 SchemaMeta extraction
  auto meta = extract_schema_meta(enc.value());
  CHECK(meta.ok() && meta.value().has_value());
  const std::string schema_json = schema_meta_to_json(*meta.value());
  CHECK(schema_json.find("\"asn\"") != std::string::npos);
  CHECK(schema_json.find("\"zone\"") != std::string::npos);
  // Explicit field_9 and field_3 should NOT be stored in SchemaMeta.fields
  CHECK(meta.value()->fields.find(9) == meta.value()->fields.end());
  CHECK(meta.value()->children.contains(9));
  CHECK(meta.value()->children.at(9)->fields.find(3) == meta.value()->children.at(9)->fields.end());

  // Blind decode recovers names & explicit field_<N>
  auto blind = omnibuf::decode_blind_json(enc.value());
  CHECK(blind.ok());
  CHECK(blind.value().find("\"asn\":64512") != std::string::npos);
  CHECK(blind.value().find("\"rssi\":-62") != std::string::npos);
  CHECK(blind.value().find("\"raw\":\"AQIDBA==\"") != std::string::npos);
  CHECK(blind.value().find("\"field_3\":\"FRA\"") != std::string::npos);
  CHECK(blind.value().find("empty_null") == std::string::npos);

  // Path getters: numeric, named, and hybrid
  auto asn = get_uint_path(enc.value(), parse_path("asn"));
  CHECK(asn.ok() && asn.value().has_value() && *asn.value() == 64512);
  auto rssi = get_int_path(enc.value(), parse_path("rssi"));
  CHECK(rssi.ok() && rssi.value().has_value() && *rssi.value() == -62);
  auto active = get_bool_path(enc.value(), parse_path("active"));
  CHECK(active.ok() && active.value().has_value() && *active.value() == true);
  auto dropped = get_bool_path(enc.value(), parse_path("dropped"));
  CHECK(dropped.ok() && dropped.value().has_value() && *dropped.value() == false);
  auto score = get_float_path(enc.value(), parse_path("score"));
  CHECK(score.ok() && score.value().has_value() && std::fabs(*score.value() - 98.5) < 1e-12);
  auto raw = get_bytes_path(enc.value(), parse_path("raw"));
  CHECK(raw.ok() && raw.value().has_value() && raw.value()->size() == 4 && (*raw.value())[0] == 1);
  auto city_num = get_text_path(enc.value(), parse_path("9.3"));
  CHECK(city_num.ok() && city_num.value().has_value() && *city_num.value() == "FRA");
  auto zone_hybrid = get_text_path(enc.value(), parse_path("9.zone"));
  CHECK(zone_hybrid.ok() && zone_hybrid.value().has_value() && *zone_hybrid.value() == "eu-central");
  auto zone_named = get_text_path(enc.value(), parse_path("field_9.zone"));
  CHECK(zone_named.ok() && zone_named.value().has_value() && *zone_named.value() == "eu-central");

  // Wire types
  auto wt_u = get_wire_type_path(enc.value(), parse_path("u_arr"));
  CHECK(wt_u.ok() && wt_u.value().has_value() && std::string(*wt_u.value()) == "array");
  auto wt_sub = get_wire_type_path(enc.value(), parse_path("9"));
  CHECK(wt_sub.ok() && wt_sub.value().has_value() && std::string(*wt_sub.value()) == "submsg");
  auto wt_missing = get_wire_type_path(enc.value(), parse_path("999"));
  CHECK(wt_missing.ok() && !wt_missing.value().has_value());

  // Check self_describing = false omits Field #0
  auto enc_no_f0 = encode_json_to_omnibuf(R"({"city":"FRA"})", false);
  CHECK(enc_no_f0.ok());
  auto meta_none = extract_schema_meta(enc_no_f0.value());
  CHECK(meta_none.ok() && !meta_none.value().has_value());
  auto city1 = get_text_path(enc_no_f0.value(), parse_path("1"));
  CHECK(city1.ok() && city1.value().has_value() && *city1.value() == "FRA");

  // Invalid JSON / non-object roots rejected
  CHECK(!encode_json_to_omnibuf("[1,2,3]", true).ok());
  CHECK(!encode_json_to_omnibuf("\"hello\"", true).ok());
  CHECK(!encode_json_to_omnibuf("42", true).ok());
  CHECK(!encode_json_to_omnibuf("{bad}", true).ok());
  CHECK(!encode_json_to_omnibuf(R"({"a":[1,"x"]})", true).ok());
  CHECK(!encode_json_to_omnibuf(R"({"a":1} trailing)", true).ok());
  CHECK(!encode_json_to_omnibuf("{\"a\":\"\xFF\"}", true).ok());

  // Unicode escape & surrogate pairs
  auto enc_uni = encode_json_to_omnibuf(R"({"emoji":"\uD83D\uDE80","umlaut":"\u00FC"})", true);
  CHECK(enc_uni.ok());
  auto emoji = get_text_path(enc_uni.value(), parse_path("emoji"));
  CHECK(emoji.ok() && emoji.value().has_value() && *emoji.value() == "\xF0\x9F\x9A\x80");
  auto umlaut = get_text_path(enc_uni.value(), parse_path("umlaut"));
  CHECK(umlaut.ok() && umlaut.value().has_value() && *umlaut.value() == "\xC3\xBC");
  // Lone surrogate rejected
  CHECK(!encode_json_to_omnibuf(R"({"bad":"\uD83D"})", true).ok());
}

void test_wire_types_and_uint_overflow() {
  omnibuf::Encoder enc;
  enc.write_uint(1, 42);
  enc.write_uint(2, static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1u);
  enc.write_sint(3, -123456789LL);
  enc.write_fixed32(4, 0xDEADBEEFu);
  enc.write_fixed64(5, 0x1122334455667788ULL);
  enc.write_sfixed32(6, -9999);
  enc.write_sfixed64(7, -999999999999LL);
  enc.write_float32(8, 1.5f);
  enc.write_float64(9, -3.25);
  enc.write_bool(10, true);
  enc.write_bool(11, false);
  enc.write_string(12, "hello");
  const std::vector<uint8_t> raw{0xDE, 0xAD};
  enc.write_bytes(13, raw);
  enc.begin_submsg(14);
  enc.write_string(3, "BER");
  enc.end_submsg();
  auto pkt = std::move(enc).finish();

  CHECK(get_uint_path(pkt, parse_path("1")).value() == 42);
  // Overflow > INT64_MAX must return error
  CHECK(!get_uint_path(pkt, parse_path("2")).ok());
  CHECK(get_int_path(pkt, parse_path("3")).value() == -123456789LL);
  CHECK(get_uint_path(pkt, parse_path("4")).value() == static_cast<int64_t>(0xDEADBEEFu));
  CHECK(get_uint_path(pkt, parse_path("5")).value() == static_cast<int64_t>(0x1122334455667788ULL));
  CHECK(get_int_path(pkt, parse_path("6")).value() == -9999);
  CHECK(get_int_path(pkt, parse_path("7")).value() == -999999999999LL);
  CHECK(std::fabs(*get_float_path(pkt, parse_path("8")).value() - 1.5) < 1e-6);
  CHECK(std::fabs(*get_float_path(pkt, parse_path("9")).value() - (-3.25)) < 1e-12);
  CHECK(*get_bool_path(pkt, parse_path("10")).value() == true);
  CHECK(*get_bool_path(pkt, parse_path("11")).value() == false);
  CHECK(*get_text_path(pkt, parse_path("12")).value() == "hello");
  CHECK(*get_bytes_path(pkt, parse_path("13")).value() == raw);
  CHECK(*get_text_path(pkt, parse_path("14.3")).value() == "BER");

  auto sub = get_submsg_path(pkt, parse_path("14"));
  CHECK(sub.ok() && sub.value().has_value());
  CHECK(*get_text_path(*sub.value(), parse_path("3")).value() == "BER");

  // Type mismatches return nullopt (not error)
  CHECK(!get_int_path(pkt, parse_path("1")).value().has_value());
  CHECK(!get_text_path(pkt, parse_path("1")).value().has_value());
  CHECK(!get_uint_path(pkt, parse_path("12")).value().has_value());
}

void test_splicing_and_dedup() {
  // Build packet with duplicate field #1 and an untouched high unknown field #50000
  omnibuf::Encoder enc;
  enc.write_uint(1, 10);
  enc.write_string(2, "keep");
  enc.write_uint(1, 20);
  enc.write_uint(50000, 777);
  auto pkt = std::move(enc).finish();

  auto s1 = splice_uint(pkt, 1, 99);
  CHECK(s1.ok());
  CHECK(*get_uint_path(s1.value(), parse_path("1")).value() == 99);
  CHECK(*get_text_path(s1.value(), parse_path("2")).value() == "keep");
  CHECK(*get_uint_path(s1.value(), parse_path("50000")).value() == 777);

  // Splice high field number (50000) without allocating huge bitset
  auto s2 = splice_int(s1.value(), 50000, -42);
  CHECK(s2.ok());
  CHECK(*get_int_path(s2.value(), parse_path("50000")).value() == -42);

  // Append brand new field #300000
  auto s3 = splice_text(s2.value(), 300000, "added");
  CHECK(s3.ok());
  CHECK(*get_text_path(s3.value(), parse_path("300000")).value() == "added");

  // Clear field #1 removes all occurrences
  auto s4 = splice_clear(s3.value(), 1);
  CHECK(s4.ok());
  CHECK(!get_wire_type_path(s4.value(), parse_path("1")).value().has_value());
  CHECK(*get_text_path(s4.value(), parse_path("2")).value() == "keep");

  // Reject invalid UTF-8 on splice_text
  CHECK(!splice_text(pkt, 2, std::string_view("\xFF\xFE", 2)).ok());
}

void test_each_messages_arrays_maps() {
  // Build packet with Field #0, scalar, array, map, and submsg
  omnibuf::SchemaMeta meta;
  meta.type_name = "Event";
  meta.fields[1] = "id";
  meta.fields[2] = "tags";
  meta.fields[3] = "labels";
  meta.fields[4] = "loc";
  auto loc_meta = std::make_shared<omnibuf::SchemaMeta>();
  loc_meta->fields[1] = "city";
  meta.children[4] = loc_meta;

  std::vector<uint8_t> pkt = omnibuf::encode_field0_schema_meta(meta);
  omnibuf::append_tag(pkt, 1, omnibuf::WireUint);
  omnibuf::append_varint(pkt, 100);
  omnibuf::append_tag(pkt, 2, omnibuf::WireArray);
  const std::vector<std::string> tags{"prod", "eu"};
  omnibuf::encode_string_arr(pkt, tags);
  omnibuf::append_tag(pkt, 3, omnibuf::WireMap);
  const std::map<std::string, uint64_t> labels{{"tier", 1}, {"zone", 2}};
  omnibuf::encode_map_string_uint(pkt, labels);
  omnibuf::append_tag(pkt, 4, omnibuf::WireSubMsg);
  omnibuf::Encoder sub;
  sub.write_string(1, "FRA");
  auto sub_bytes = std::move(sub).finish();
  omnibuf::append_varint(pkt, sub_bytes.size());
  pkt.insert(pkt.end(), sub_bytes.begin(), sub_bytes.end());

  // Top-level message
  auto top = materialize_each(pkt, {});
  CHECK(top.ok() && top.value().size() == 4);
  CHECK(top.value()[0].field_num == 1 && *top.value()[0].name == "id" && top.value()[0].value.i64 == 100);
  CHECK(top.value()[1].field_num == 2 && *top.value()[1].name == "tags" && top.value()[1].wire_type == "array");
  CHECK(top.value()[2].field_num == 3 && *top.value()[2].name == "labels" && top.value()[2].wire_type == "map");
  CHECK(top.value()[3].field_num == 4 && *top.value()[3].name == "loc" && top.value()[3].wire_type == "submsg");

  // Array at path 'tags'
  auto arr = materialize_each(pkt, parse_path("tags"));
  CHECK(arr.ok() && arr.value().size() == 2);
  CHECK(arr.value()[0].field_num == 0 && !arr.value()[0].name.has_value() && arr.value()[0].value.text == "prod");
  CHECK(arr.value()[1].field_num == 1 && arr.value()[1].value.text == "eu");

  // Map at path 'labels'
  auto mp = materialize_each(pkt, parse_path("labels"));
  CHECK(mp.ok() && mp.value().size() == 2);
  CHECK(!mp.value()[0].field_num.has_value() && *mp.value()[0].name == "tier" && mp.value()[0].value.i64 == 1);
  CHECK(!mp.value()[1].field_num.has_value() && *mp.value()[1].name == "zone" && mp.value()[1].value.i64 == 2);

  // Submessage at path 'loc' (inherits child Field #0)
  auto sub_rows = materialize_each(pkt, parse_path("loc"));
  CHECK(sub_rows.ok() && sub_rows.value().size() == 1);
  CHECK(sub_rows.value()[0].field_num == 1 && *sub_rows.value()[0].name == "city" &&
        sub_rows.value()[0].value.text == "FRA");
}

void test_hostile_and_corrupt_packets() {
  // 1. Invalid UTF-8 in WireString
  std::vector<uint8_t> bad_utf8;
  omnibuf::append_tag(bad_utf8, 1, omnibuf::WireString);
  omnibuf::append_varint(bad_utf8, 2);
  bad_utf8.push_back(0xFF);
  bad_utf8.push_back(0xFE);
  CHECK(!omnibuf::validate_message_bytes(bad_utf8, 0).ok());
  CHECK(!get_text_path(bad_utf8, parse_path("1")).ok());
  CHECK(!materialize_each(bad_utf8, {}).ok());

  // 2. Depth > 32
  std::vector<uint8_t> deep;
  for (int i = 0; i < 34; ++i) {
    std::vector<uint8_t> next;
    omnibuf::append_tag(next, 1, omnibuf::WireSubMsg);
    omnibuf::append_varint(next, deep.size());
    next.insert(next.end(), deep.begin(), deep.end());
    deep = std::move(next);
  }
  CHECK(!omnibuf::validate_message_bytes(deep, 0).ok());

  // 3. Truncated varint
  const std::vector<uint8_t> trunc{0x00, 0x01, 0x02};  // 9-byte varint with only 3 bytes
  CHECK(!omnibuf::validate_message_bytes(trunc, 0).ok());
  CHECK(!get_uint_path(trunc, parse_path("1")).ok());

  // 4. Bad Field #0 wire type (Field #0 with WireUint instead of WireSubMsg)
  std::vector<uint8_t> bad_f0;
  omnibuf::append_tag(bad_f0, 0, omnibuf::WireUint);
  omnibuf::append_varint(bad_f0, 1);
  CHECK(!omnibuf::validate_message_bytes(bad_f0, 0).ok());
  CHECK(!extract_schema_meta(bad_f0).ok());
}

void test_fast_walker_and_field0_cache() {
  // 1. High field numbers (4-byte tag 50000 and 9-byte tag 500000000), trailing 1-byte bool,
  //    duplicate scalar last-write-wins, and empty string at end of message.
  omnibuf::Encoder enc;
  enc.write_uint(1, 10);
  enc.write_uint(1, 20);  // last write wins
  enc.write_string(50000, "mid");
  enc.write_uint(500000000, 123456789ULL);
  enc.write_string(2, "");
  enc.write_bool(3, true);  // 1-byte tag at very end (p == end)
  auto pkt = std::move(enc).finish();

  {
    const uint32_t id1 = 1;
    auto r = fast::fast_locate_numeric_leaf<false>(pkt.data(), pkt.size(), 0, &id1, 1);
    CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireUint);
    CHECK(fast::decode_varint_exact(r.ptr, r.len()) == 20);
  }
  {
    const uint32_t id = 50000;
    auto r = fast::fast_locate_numeric_leaf<false>(pkt.data(), pkt.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireString);
    CHECK(std::string_view(reinterpret_cast<const char*>(r.ptr), r.len()) == "mid");
  }
  {
    const uint32_t id = 500000000;
    auto r = fast::fast_locate_numeric_leaf<false>(pkt.data(), pkt.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireUint);
    CHECK(fast::decode_varint_exact(r.ptr, r.len()) == 123456789ULL);
  }
  {
    const uint32_t id = 2;
    auto r = fast::fast_locate_numeric_leaf<false>(pkt.data(), pkt.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireString &&
          r.len() == 0);
  }
  {
    const uint32_t id = 3;
    auto r = fast::fast_locate_numeric_leaf<false>(pkt.data(), pkt.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireBoolTrue);
  }

  // 2. Split submessage triggers NeedSlowPath so caller merges both segments.
  std::vector<uint8_t> split_pkt;
  {
    omnibuf::Encoder s1;
    s1.write_string(1, "eu");
    auto b1 = std::move(s1).finish();
    omnibuf::append_tag(split_pkt, 9, omnibuf::WireSubMsg);
    omnibuf::append_varint(split_pkt, b1.size());
    split_pkt.insert(split_pkt.end(), b1.begin(), b1.end());

    omnibuf::Encoder s2;
    s2.write_string(3, "FRA");
    auto b2 = std::move(s2).finish();
    omnibuf::append_tag(split_pkt, 9, omnibuf::WireSubMsg);
    omnibuf::append_varint(split_pkt, b2.size());
    split_pkt.insert(split_pkt.end(), b2.begin(), b2.end());
  }
  {
    const uint32_t ids[2] = {9, 3};
    auto r = fast::fast_locate_numeric_leaf<false>(split_pkt.data(), split_pkt.size(), 0, ids, 2);
    CHECK(r.status() == FastLocateStatus::NeedSlowPath);
    auto slow = get_text_path(split_pkt, parse_path("9.3"));
    CHECK(slow.ok() && slow.value().has_value() && *slow.value() == "FRA");
  }
  {
    const uint32_t id = 9;
    auto r = fast::fast_locate_numeric_leaf<false, true>(split_pkt.data(), split_pkt.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::NeedSlowPath);
    auto sub = get_submsg_path(split_pkt, parse_path("9"));
    CHECK(sub.ok() && sub.value().has_value());
    CHECK(*get_text_path(*sub.value(), parse_path("1")).value() == "eu");
    CHECK(*get_text_path(*sub.value(), parse_path("3")).value() == "FRA");
  }

  // 3. CachedPath Field #0 MRU cache across 5 rotating schemas (exceeding 4 slots).
  CachedPath cp;
  CHECK(append_path_string("location.city", cp.steps).ok());
  cp.finalize(2);
  CHECK(!cp.all_numeric && cp.depth == 2);

  std::vector<std::vector<uint8_t>> pkts;
  const std::array<std::string, 5> cities{"FRA", "IAD", "SJC", "NRT", "SIN"};
  for (size_t k = 0; k < 5; ++k) {
    omnibuf::SchemaMeta m;
    const uint32_t loc_f = static_cast<uint32_t>(k + 2);
    const uint32_t city_f = static_cast<uint32_t>(k + 1);
    m.fields[loc_f] = "location";
    auto cm = std::make_shared<omnibuf::SchemaMeta>();
    cm->fields[city_f] = "city";
    m.children[loc_f] = cm;
    auto p = omnibuf::encode_field0_schema_meta(m);
    omnibuf::Encoder sub;
    sub.write_string(city_f, cities[k]);
    auto sb = std::move(sub).finish();
    omnibuf::append_tag(p, loc_f, omnibuf::WireSubMsg);
    omnibuf::append_varint(p, sb.size());
    p.insert(p.end(), sb.begin(), sb.end());
    pkts.push_back(std::move(p));
  }
  for (int round = 0; round < 3; ++round) {
    for (size_t k = 0; k < 5; ++k) {
      auto f0 = cp.lookup_f0(pkts[k].data(), pkts[k].size());
      CHECK(!f0.corrupt && f0.hit_resolved);
      auto r = fast::fast_locate_numeric_leaf<true>(
          pkts[k].data(), pkts[k].size(), f0.f0_end, f0.ids, cp.depth);
      CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireString);
      CHECK(std::string_view(reinterpret_cast<const char*>(r.ptr), r.len()) == cities[k]);
    }
  }

  // 4. Second Field #0 later in packet overrides leading Field #0: RejectField0 MUST trigger NeedSlowPath!
  {
    omnibuf::SchemaMeta m1;
    m1.fields[1] = "city";
    auto p = omnibuf::encode_field0_schema_meta(m1);
    omnibuf::append_tag(p, 1, omnibuf::WireString);
    omnibuf::append_varint(p, 3);
    p.insert(p.end(), {'O', 'L', 'D'});
    omnibuf::append_tag(p, 2, omnibuf::WireString);
    omnibuf::append_varint(p, 3);
    p.insert(p.end(), {'N', 'E', 'W'});
    // Second Field #0 renames field 1 -> "legacy" and field 2 -> "city"
    omnibuf::SchemaMeta m2;
    m2.fields[1] = "legacy";
    m2.fields[2] = "city";
    omnibuf::append_field0_schema_meta(p, m2);

    CachedPath cp_city;
    CHECK(append_path_string("city", cp_city.steps).ok());
    cp_city.finalize(2);
    auto f0 = cp_city.lookup_f0(p.data(), p.size());
    CHECK(!f0.corrupt && f0.hit_resolved && f0.ids[0] == 1);
    auto r = fast::fast_locate_numeric_leaf<true>(p.data(), p.size(), f0.f0_end, f0.ids, 1);
    CHECK(r.status() == FastLocateStatus::NeedSlowPath);
    auto slow = get_text_path(p, cp_city.steps);
    CHECK(slow.ok() && slow.value().has_value() && *slow.value() == "NEW");
  }

  // 5. Corrupt inputs rejected safely by fast walker (reserved prefix 0x08, truncated varint, bad F0)
  {
    const std::array<uint8_t, 2> bad_reserved{0x08, 0x01};
    const uint32_t id = 1;
    auto r = fast::fast_locate_numeric_leaf<false>(bad_reserved.data(), bad_reserved.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Corrupt);
  }
  {
    // Field 1 WireUint with truncated 4-byte varint (0x04 followed by only 1 byte)
    const std::array<uint8_t, 3> trunc_u{0x21, 0x04, 0x00};
    const uint32_t id = 1;
    auto r = fast::fast_locate_numeric_leaf<false>(trunc_u.data(), trunc_u.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Corrupt);
  }
  {
    // Field 1 WireString with length 50 exceeding 4-byte buffer
    const std::array<uint8_t, 4> trunc_s{0x35, (50u << 1) | 1u, 'a', 'b'};
    const uint32_t id = 1;
    auto r = fast::fast_locate_numeric_leaf<false>(trunc_s.data(), trunc_s.size(), 0, &id, 1);
    CHECK(r.status() == FastLocateStatus::Corrupt);
  }
}

void test_external_schema_split_strip_attach_and_getters() {
  // 1. Canonical extract / strip / attach round-trip
  const std::string json =
      R"({"asn":64512,"rssi":-62,"active":true,"score":98.5,"raw":"base64:AQID","location":{"region":"eu-central","city":"FRA"}})";
  auto full = encode_json_to_omnibuf(json, true);
  CHECK(full.ok());

  auto schema = extract_schema_bytes(full.value());
  CHECK(schema.ok() && schema.value().has_value());
  CHECK(!schema.value()->empty() && (*schema.value())[0] == 0x19u);

  auto stripped_v = strip_schema_view(full.value());
  CHECK(stripped_v.ok() && !stripped_v.value().use_owned);  // single leading F0 fast path!
  const auto stripped = std::vector<uint8_t>(stripped_v.value().span().begin(),
                                             stripped_v.value().span().end());
  CHECK(stripped.size() < full.value().size());
  CHECK(!extract_schema_bytes(stripped).value().has_value());

  // Stripping already-compact packet returns unchanged (fast path, no copy)
  auto stripped2 = strip_schema_view(stripped);
  CHECK(stripped2.ok() && !stripped2.value().use_owned);
  CHECK(stripped2.value().span().size() == stripped.size());

  // Round-trip attach restores exact original bytes
  auto attached = attach_schema_bytes(stripped, *schema.value());
  CHECK(attached.ok() && attached.value() == full.value());

  // Empty schema in attach validates framing and returns payload unchanged
  auto attached_empty = attach_schema_bytes(full.value(), {});
  CHECK(attached_empty.ok() && attached_empty.value() == full.value());

  // Attach onto payload that already has Field #0 replaces old Field #0
  omnibuf::SchemaMeta alt_meta;
  alt_meta.fields[1] = "peer_asn";
  auto alt_schema = omnibuf::encode_field0_schema_meta(alt_meta);
  auto replaced = attach_schema_bytes(full.value(), alt_schema);
  CHECK(replaced.ok());
  auto replaced_ext = extract_schema_bytes(replaced.value());
  CHECK(replaced_ext.ok() && replaced_ext.value().has_value() && *replaced_ext.value() == alt_schema);
  auto replaced_asn = get_uint_path(replaced.value(), parse_path("peer_asn"));
  CHECK(replaced_asn.ok() && replaced_asn.value().has_value() && *replaced_asn.value() == 64512);

  // 2. Non-leading & multiple Field #0 blocks: extract concatenates, strip removes all
  {
    omnibuf::SchemaMeta m1;
    m1.fields[1] = "first";
    omnibuf::SchemaMeta m2;
    m2.fields[2] = "second";
    std::vector<uint8_t> pkt;
    omnibuf::append_tag(pkt, 1, omnibuf::WireString);
    omnibuf::append_varint(pkt, 3);
    pkt.insert(pkt.end(), {'o', 'n', 'e'});
    omnibuf::append_field0_schema_meta(pkt, m1);
    omnibuf::append_tag(pkt, 2, omnibuf::WireUint);
    omnibuf::append_varint(pkt, 42);
    omnibuf::append_field0_schema_meta(pkt, m2);

    auto ext_multi = extract_schema_bytes(pkt);
    CHECK(ext_multi.ok() && ext_multi.value().has_value());
    auto strip_multi = strip_schema_bytes(pkt);
    CHECK(strip_multi.ok());
    CHECK(!extract_schema_bytes(strip_multi.value()).value().has_value());
    CHECK(*get_text_path(strip_multi.value(), parse_path("first"), *ext_multi.value()).value() ==
          "one");
    CHECK(*get_uint_path(strip_multi.value(), parse_path("second"), *ext_multi.value()).value() ==
          42);

    // CachedPath::lookup_ext_schema handles multi-block external schema too
    CachedPath cp;
    CHECK(append_path_string("second", cp.steps).ok());
    cp.finalize(2);
    auto lu = cp.lookup_ext_schema(ext_multi.value()->data(), ext_multi.value()->size());
    CHECK(!lu.corrupt && lu.hit_resolved && lu.ids[0] == 2);
  }

  // 3. All typed getters + decode_blind_json_with_schema over compact payload
  const auto& ext_s = *schema.value();
  CHECK(*get_uint_path(stripped, parse_path("asn"), ext_s).value() == 64512);
  CHECK(*get_int_path(stripped, parse_path("rssi"), ext_s).value() == -62);
  CHECK(*get_bool_path(stripped, parse_path("active"), ext_s).value() == true);
  CHECK(std::fabs(*get_float_path(stripped, parse_path("score"), ext_s).value() - 98.5) < 1e-12);
  CHECK(get_bytes_path(stripped, parse_path("raw"), ext_s).value()->size() == 3);
  CHECK(*get_text_path(stripped, parse_path("location.city"), ext_s).value() == "FRA");
  CHECK(std::string(*get_wire_type_path(stripped, parse_path("location.city"), ext_s).value()) ==
        "string");
  auto sub_loc = get_submsg_path(stripped, parse_path("location"), ext_s);
  CHECK(sub_loc.ok() && sub_loc.value().has_value());

  auto blind_full = omnibuf::decode_blind_json(full.value());
  auto blind_split = decode_blind_json_with_schema(stripped, ext_s);
  CHECK(blind_full.ok() && blind_split.ok() && blind_full.value() == blind_split.value());

  // 4. Inline Field #0 overrides external schema in both getters and blind JSON
  {
    omnibuf::SchemaMeta ext_m;
    ext_m.fields[1] = "city";
    ext_m.fields[2] = "region";
    auto ext_bytes = omnibuf::encode_field0_schema_meta(ext_m);

    omnibuf::SchemaMeta inline_m;
    inline_m.fields[1] = "legacy_city";
    inline_m.fields[3] = "city";
    auto pkt = omnibuf::encode_field0_schema_meta(inline_m);
    omnibuf::append_tag(pkt, 1, omnibuf::WireString);
    omnibuf::append_varint(pkt, 3);
    pkt.insert(pkt.end(), {'O', 'L', 'D'});
    omnibuf::append_tag(pkt, 2, omnibuf::WireString);
    omnibuf::append_varint(pkt, 2);
    pkt.insert(pkt.end(), {'e', 'u'});
    omnibuf::append_tag(pkt, 3, omnibuf::WireString);
    omnibuf::append_varint(pkt, 3);
    pkt.insert(pkt.end(), {'N', 'E', 'W'});

    // Fast walker with RejectField0=true must signal NeedSlowPath when inline Field #0 exists
    CachedPath cp;
    CHECK(append_path_string("city", cp.steps).ok());
    cp.finalize(2);
    auto lu = cp.lookup_ext_schema(ext_bytes.data(), ext_bytes.size());
    CHECK(!lu.corrupt && lu.hit_resolved && lu.ids[0] == 1);
    auto fast_r =
        fast::fast_locate_numeric_leaf<true>(pkt.data(), pkt.size(), 0, lu.ids, cp.depth);
    CHECK(fast_r.status() == FastLocateStatus::NeedSlowPath);

    // Slow path merges inline Field #0 on top of external schema
    CHECK(*get_text_path(pkt, parse_path("city"), ext_bytes).value() == "NEW");
    CHECK(*get_text_path(pkt, parse_path("legacy_city"), ext_bytes).value() == "OLD");
    CHECK(*get_text_path(pkt, parse_path("region"), ext_bytes).value() == "eu");

    auto j = decode_blind_json_with_schema(pkt, ext_bytes);
    CHECK(j.ok());
    CHECK(j.value() == R"({"city":"NEW","legacy_city":"OLD","region":"eu"})");
  }

  // 5. Rotating 5 distinct external schemas in CachedPath::lookup_ext_schema (exceeds 4 MRU slots)
  {
    CachedPath cp;
    CHECK(append_path_string("location.city", cp.steps).ok());
    cp.finalize(2);
    std::vector<std::vector<uint8_t>> schemas;
    std::vector<std::vector<uint8_t>> bodies;
    const std::array<std::string, 5> cities{"FRA", "IAD", "SJC", "NRT", "SIN"};
    for (size_t k = 0; k < 5; ++k) {
      omnibuf::SchemaMeta m;
      const uint32_t lf = static_cast<uint32_t>(k + 2);
      const uint32_t cf = static_cast<uint32_t>(k + 1);
      m.fields[lf] = "location";
      auto cm = std::make_shared<omnibuf::SchemaMeta>();
      cm->fields[cf] = "city";
      m.children[lf] = cm;
      schemas.push_back(omnibuf::encode_field0_schema_meta(m));
      omnibuf::Encoder enc;
      enc.begin_submsg(lf);
      enc.write_string(cf, cities[k]);
      enc.end_submsg();
      bodies.push_back(std::move(enc).finish());
    }
    for (int round = 0; round < 3; ++round) {
      for (size_t k = 0; k < 5; ++k) {
        auto lu = cp.lookup_ext_schema(schemas[k].data(), schemas[k].size());
        CHECK(!lu.corrupt && lu.hit_resolved);
        auto r = fast::fast_locate_numeric_leaf<true>(
            bodies[k].data(), bodies[k].size(), 0, lu.ids, cp.depth);
        CHECK(r.status() == FastLocateStatus::Found && r.wire_type() == omnibuf::WireString);
        CHECK(std::string_view(reinterpret_cast<const char*>(r.ptr), r.len()) == cities[k]);
      }
    }
  }

  // 6. Corrupt / non-Field-#0 external schema rejection
  {
    // Regular payload (field #1) is NOT a valid external schema
    CHECK(!validate_external_schema_blob(stripped).ok());
    CHECK(!attach_schema_bytes(stripped, stripped).ok());
    CHECK(!decode_blind_json_with_schema(stripped, stripped).ok());
    CHECK(!get_text_path(stripped, parse_path("location.city"), stripped).ok());
    CHECK(!get_uint_path(stripped, parse_path("1"), stripped).ok());

    // Bad Field #0 wire type (WireUint instead of WireSubMsg)
    const std::vector<uint8_t> bad_wt{0x01, 0x03};
    CHECK(!validate_external_schema_blob(bad_wt).ok());
    CHECK(!attach_schema_bytes(stripped, bad_wt).ok());

    // Truncated Field #0 block
    const std::vector<uint8_t> trunc_f0{0x19, 0x15, 0x35};
    CHECK(!validate_external_schema_blob(trunc_f0).ok());

    // Numeric CachedPath also rejects corrupt external schema
    CachedPath cp_num;
    CHECK(append_path_string("1", cp_num.steps).ok());
    cp_num.finalize(2);
    CHECK(cp_num.all_numeric);
    CHECK(cp_num.lookup_ext_schema(stripped.data(), stripped.size()).corrupt);
    CHECK(cp_num.lookup_ext_schema(bad_wt.data(), bad_wt.size()).corrupt);
    CHECK(!cp_num.lookup_ext_schema(ext_s.data(), ext_s.size()).corrupt);
  }
}

}  // namespace

int main() {
  test_json_roundtrip_and_rules();
  test_wire_types_and_uint_overflow();
  test_splicing_and_dedup();
  test_each_messages_arrays_maps();
  test_hostile_and_corrupt_packets();
  test_fast_walker_and_field0_cache();
  test_external_schema_split_strip_attach_and_getters();

  if (g_failures == 0) {
    std::cout << "ALL CORE UNIT TESTS PASSED\n";
    return 0;
  }
  std::cerr << g_failures << " TEST FAILURE(S)\n";
  return 1;
}
