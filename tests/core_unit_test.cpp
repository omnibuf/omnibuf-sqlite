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

}  // namespace

int main() {
  test_json_roundtrip_and_rules();
  test_wire_types_and_uint_overflow();
  test_splicing_and_dedup();
  test_each_messages_arrays_maps();
  test_hostile_and_corrupt_packets();

  if (g_failures == 0) {
    std::cout << "ALL CORE UNIT TESTS PASSED\n";
    return 0;
  }
  std::cerr << g_failures << " TEST FAILURE(S)\n";
  return 1;
}
