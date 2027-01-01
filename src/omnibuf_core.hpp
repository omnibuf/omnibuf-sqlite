#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <locale>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include "omnibuf/omnibuf.hpp"

namespace omnibuf_sqlite {

[[nodiscard]] inline const char* wire_type_name(uint8_t wt) noexcept {
  switch (wt) {
    case omnibuf::WireUint:
      return "uint";
    case omnibuf::WireSint:
      return "sint";
    case omnibuf::WireBoolFalse:
    case omnibuf::WireBoolTrue:
      return "bool";
    case omnibuf::WireFixed32:
      return "fixed32";
    case omnibuf::WireFixed64:
      return "fixed64";
    case omnibuf::WireSfixed32:
      return "sfixed32";
    case omnibuf::WireSfixed64:
      return "sfixed64";
    case omnibuf::WireFloat32:
      return "float32";
    case omnibuf::WireFloat64:
      return "float64";
    case omnibuf::WireString:
      return "string";
    case omnibuf::WireBytes:
      return "bytes";
    case omnibuf::WireSubMsg:
      return "submsg";
    case omnibuf::WireArray:
      return "array";
    case omnibuf::WireMap:
      return "map";
    case omnibuf::WireExtended:
      return "extended";
    default:
      return nullptr;
  }
}

[[nodiscard]] inline std::optional<uint32_t> parse_field_number_str(std::string_view s) noexcept {
  if (s.empty() || s[0] == '0') return std::nullopt;
  for (char c : s) {
    if (c < '0' || c > '9') return std::nullopt;
  }
  uint64_t v = 0;
  const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  if (ec != std::errc{} || ptr != s.data() + s.size() || v == 0 || v > omnibuf::MAX_FIELD_NUMBER) {
    return std::nullopt;
  }
  return static_cast<uint32_t>(v);
}

[[nodiscard]] inline std::optional<uint32_t> parse_explicit_field_name(
    std::string_view key,
    bool reject_proto_reserved = true) noexcept {
  constexpr std::string_view kPrefix = "field_";
  if (!key.starts_with(kPrefix)) return std::nullopt;
  auto num = parse_field_number_str(key.substr(kPrefix.size()));
  if (!num) return std::nullopt;
  if (reject_proto_reserved && *num >= 19000u && *num <= 19999u) return std::nullopt;
  return num;
}

// ============================================================================
// Field #0 SchemaMeta extraction & JSON serialization
// ============================================================================

[[nodiscard]] inline omnibuf::Result<std::optional<omnibuf::SchemaMeta>> extract_schema_meta(
    std::span<const uint8_t> packet,
    omnibuf::DecodeOptions opts = {}) {
  omnibuf::DecodeState state{opts, 0};
  if (packet.size() > state.opts.max_message_bytes) {
    return omnibuf::Error{"omnibuf: message exceeds max_message_bytes"};
  }
  std::shared_ptr<omnibuf::SchemaMeta> merged;
  size_t pos = 0;
  const size_t n = packet.size();
  while (pos < n) {
    const auto [tag, tn] = omnibuf::decode_varint(packet.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: invalid or truncated field tag"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) {
        return omnibuf::Error{"omnibuf: Field #0 must use WireSubMsg (12)"};
      }
      auto body_res = omnibuf::read_len_slice(packet, pos, 0);
      if (!body_res) return omnibuf::Error{body_res.error()};
      auto meta_res = omnibuf::decode_schema_meta(body_res.value().slice, 1, state);
      if (!meta_res) return omnibuf::Error{meta_res.error()};
      omnibuf::merge_schema_meta_in_place(merged, std::move(meta_res.value()));
      pos = body_res.value().next_pos;
    } else {
      auto val_res = omnibuf::validate_value(packet, pos, wt, 0, state);
      if (!val_res) return omnibuf::Error{val_res.error()};
      pos = val_res.value();
    }
  }
  if (!merged) return std::optional<omnibuf::SchemaMeta>{std::nullopt};
  return std::optional<omnibuf::SchemaMeta>{std::move(*merged)};
}

inline void append_schema_meta_json(std::string& out, const omnibuf::SchemaMeta& meta, int depth = 0) {
  out += "{\"type_name\":";
  omnibuf::detail::append_json_escaped_string(out, meta.type_name);
  out += ",\"fields\":{";
  bool first_f = true;
  for (const auto& [fnum, fname] : meta.fields) {
    if (!first_f) out.push_back(',');
    first_f = false;
    out.push_back('"');
    out += omnibuf::detail::int_to_dec(fnum);
    out += "\":";
    omnibuf::detail::append_json_escaped_string(out, fname);
  }
  out += "},\"children\":{";
  if (depth < omnibuf::MAX_CONTAINER_DEPTH) {
    bool first_c = true;
    for (const auto& [fnum, child] : meta.children) {
      if (!child) continue;
      if (!first_c) out.push_back(',');
      first_c = false;
      out.push_back('"');
      out += omnibuf::detail::int_to_dec(fnum);
      out += "\":";
      append_schema_meta_json(out, *child, depth + 1);
    }
  }
  out += "}}";
}

[[nodiscard]] inline std::string schema_meta_to_json(const omnibuf::SchemaMeta& meta) {
  std::string out;
  out.reserve(128);
  append_schema_meta_json(out, meta, 0);
  return out;
}

// ============================================================================
// External Field #0 schema validation, splitting, stripping, and attachment
// ============================================================================

[[nodiscard]] inline omnibuf::Result<void> validate_external_schema_blob(
    std::span<const uint8_t> schema,
    omnibuf::DecodeState& state) {
  if (schema.size() > state.opts.max_message_bytes) {
    return omnibuf::Error{"omnibuf: external schema exceeds max_message_bytes"};
  }
  size_t pos = 0;
  const size_t n = schema.size();
  while (pos < n) {
    const auto [tag, tn] = omnibuf::decode_varint(schema.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: invalid or truncated tag in external schema"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum != 0) {
      return omnibuf::Error{"omnibuf: external schema must contain only Field #0 blocks"};
    }
    if (wt != omnibuf::WireSubMsg) {
      return omnibuf::Error{"omnibuf: Field #0 must use WireSubMsg (12)"};
    }
    auto body_res = omnibuf::read_len_slice(schema, pos, 0);
    if (!body_res) return omnibuf::Error{body_res.error()};
    auto valid = omnibuf::validate_field0_slice(body_res.value().slice, 1, state);
    if (!valid) return omnibuf::Error{valid.error()};
    pos = body_res.value().next_pos;
  }
  return omnibuf::Result<void>::success();
}

[[nodiscard]] inline omnibuf::Result<void> validate_external_schema_blob(
    std::span<const uint8_t> schema,
    omnibuf::DecodeOptions opts = {}) {
  omnibuf::DecodeState state{opts, 0};
  return validate_external_schema_blob(schema, state);
}

[[nodiscard]] inline omnibuf::Result<std::shared_ptr<omnibuf::SchemaMeta>>
decode_external_schema_blob(std::span<const uint8_t> schema, omnibuf::DecodeState& state) {
  if (schema.size() > state.opts.max_message_bytes) {
    return omnibuf::Error{"omnibuf: external schema exceeds max_message_bytes"};
  }
  std::shared_ptr<omnibuf::SchemaMeta> merged;
  size_t pos = 0;
  const size_t n = schema.size();
  while (pos < n) {
    const auto [tag, tn] = omnibuf::decode_varint(schema.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: invalid or truncated tag in external schema"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum != 0) {
      return omnibuf::Error{"omnibuf: external schema must contain only Field #0 blocks"};
    }
    if (wt != omnibuf::WireSubMsg) {
      return omnibuf::Error{"omnibuf: Field #0 must use WireSubMsg (12)"};
    }
    auto body_res = omnibuf::read_len_slice(schema, pos, 0);
    if (!body_res) return omnibuf::Error{body_res.error()};
    auto meta_res = omnibuf::decode_schema_meta(body_res.value().slice, 1, state);
    if (!meta_res) return omnibuf::Error{meta_res.error()};
    omnibuf::merge_schema_meta_in_place(merged, std::move(meta_res.value()));
    pos = body_res.value().next_pos;
  }
  return merged;
}

[[nodiscard]] inline omnibuf::Result<void> validate_message_framing(
    std::span<const uint8_t> packet,
    omnibuf::DecodeOptions opts = {}) {
  omnibuf::DecodeState state{opts, 0};
  if (packet.size() > state.opts.max_message_bytes) {
    return omnibuf::Error{"omnibuf: message exceeds max_message_bytes"};
  }
  size_t pos = 0;
  const size_t n = packet.size();
  while (pos < n) {
    const auto [tag, tn] = omnibuf::decode_varint(packet.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: invalid or truncated field tag"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) {
        return omnibuf::Error{"omnibuf: Field #0 must use WireSubMsg (12)"};
      }
      auto body_res = omnibuf::read_len_slice(packet, pos, 0);
      if (!body_res) return omnibuf::Error{body_res.error()};
      auto valid = omnibuf::validate_field0_slice(body_res.value().slice, 1, state);
      if (!valid) return omnibuf::Error{valid.error()};
      pos = body_res.value().next_pos;
    } else {
      const auto sk = omnibuf::skip_value_checked(packet, pos, wt);
      if (!sk.ok) return omnibuf::Error{"omnibuf: truncated or invalid field payload"};
      pos = sk.next_pos;
    }
  }
  return omnibuf::Result<void>::success();
}

[[nodiscard]] inline omnibuf::Result<std::optional<std::vector<uint8_t>>> extract_schema_bytes(
    std::span<const uint8_t> packet,
    omnibuf::DecodeOptions opts = {}) {
  omnibuf::DecodeState state{opts, 0};
  if (packet.size() > state.opts.max_message_bytes) {
    return omnibuf::Error{"omnibuf: message exceeds max_message_bytes"};
  }
  std::vector<uint8_t> out;
  bool found_f0 = false;
  size_t pos = 0;
  const size_t n = packet.size();
  while (pos < n) {
    const size_t field_start = pos;
    const auto [tag, tn] = omnibuf::decode_varint(packet.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: invalid or truncated field tag"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) {
        return omnibuf::Error{"omnibuf: Field #0 must use WireSubMsg (12)"};
      }
      auto body_res = omnibuf::read_len_slice(packet, pos, 0);
      if (!body_res) return omnibuf::Error{body_res.error()};
      const auto body = body_res.value().slice;
      auto valid = omnibuf::validate_field0_slice(body, 1, state);
      if (!valid) return omnibuf::Error{valid.error()};
      const size_t next_pos = body_res.value().next_pos;
      if (packet[field_start] == 0x19u) {
        out.insert(out.end(), packet.data() + field_start, packet.data() + next_pos);
      } else {
        out.push_back(0x19u);
        omnibuf::append_varint(out, body.size());
        out.insert(out.end(), body.begin(), body.end());
      }
      found_f0 = true;
      pos = next_pos;
    } else {
      auto val_res = omnibuf::validate_value(packet, pos, wt, 0, state);
      if (!val_res) return omnibuf::Error{val_res.error()};
      pos = val_res.value();
    }
  }
  if (!found_f0) return std::optional<std::vector<uint8_t>>{std::nullopt};
  return std::optional<std::vector<uint8_t>>{std::move(out)};
}

struct StripSchemaResult {
  std::span<const uint8_t> borrowed{};
  std::vector<uint8_t> owned;
  bool use_owned = false;

  [[nodiscard]] std::span<const uint8_t> span() const noexcept {
    return use_owned ? std::span<const uint8_t>(owned) : borrowed;
  }
};

[[nodiscard]] inline omnibuf::Result<StripSchemaResult> strip_schema_view(
    std::span<const uint8_t> packet,
    omnibuf::DecodeOptions opts = {}) {
  omnibuf::DecodeState state{opts, 0};
  if (packet.size() > state.opts.max_message_bytes) {
    return omnibuf::Error{"omnibuf: message exceeds max_message_bytes"};
  }
  StripSchemaResult out{};
  size_t pos = 0;
  const size_t n = packet.size();
  size_t f0_count = 0;
  size_t leading_f0_end = 0;

  while (pos < n) {
    const size_t field_start = pos;
    const auto [tag, tn] = omnibuf::decode_varint(packet.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: invalid or truncated field tag"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) {
        return omnibuf::Error{"omnibuf: Field #0 must use WireSubMsg (12)"};
      }
      auto body_res = omnibuf::read_len_slice(packet, pos, 0);
      if (!body_res) return omnibuf::Error{body_res.error()};
      auto valid = omnibuf::validate_field0_slice(body_res.value().slice, 1, state);
      if (!valid) return omnibuf::Error{valid.error()};
      pos = body_res.value().next_pos;
      if (f0_count == 0 && field_start == 0) {
        leading_f0_end = pos;
      } else if (!out.use_owned) {
        out.use_owned = true;
        out.owned.reserve(n - leading_f0_end);
        if (field_start > leading_f0_end) {
          out.owned.insert(out.owned.end(), packet.data() + leading_f0_end,
                           packet.data() + field_start);
        }
      }
      ++f0_count;
    } else {
      const auto sk = omnibuf::skip_value_checked(packet, pos, wt);
      if (!sk.ok) return omnibuf::Error{"omnibuf: truncated or invalid field payload"};
      pos = sk.next_pos;
      if (out.use_owned) {
        out.owned.insert(out.owned.end(), packet.data() + field_start, packet.data() + pos);
      }
    }
  }

  if (!out.use_owned) {
    out.borrowed = (f0_count == 0) ? packet : packet.subspan(leading_f0_end);
  }
  return out;
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> strip_schema_bytes(
    std::span<const uint8_t> packet,
    omnibuf::DecodeOptions opts = {}) {
  auto res = strip_schema_view(packet, opts);
  if (!res) return omnibuf::Error{res.error()};
  if (res.value().use_owned) return std::move(res.value().owned);
  const auto sp = res.value().span();
  return std::vector<uint8_t>(sp.begin(), sp.end());
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> attach_schema_bytes(
    std::span<const uint8_t> packet,
    std::span<const uint8_t> schema,
    omnibuf::DecodeOptions opts = {}) {
  if (schema.empty()) {
    auto ok = validate_message_framing(packet, opts);
    if (!ok) return omnibuf::Error{ok.error()};
    return std::vector<uint8_t>(packet.begin(), packet.end());
  }
  auto s_ok = validate_external_schema_blob(schema, opts);
  if (!s_ok) return omnibuf::Error{s_ok.error()};
  auto stripped = strip_schema_view(packet, opts);
  if (!stripped) return omnibuf::Error{stripped.error()};
  const auto body = stripped.value().span();
  if (schema.size() > opts.max_message_bytes ||
      body.size() > opts.max_message_bytes - schema.size()) {
    return omnibuf::Error{"omnibuf: attached message exceeds max_message_bytes"};
  }
  std::vector<uint8_t> out;
  out.reserve(schema.size() + body.size());
  out.insert(out.end(), schema.begin(), schema.end());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

[[nodiscard]] inline omnibuf::Result<std::string> decode_blind_json_with_schema(
    std::span<const uint8_t> packet,
    std::span<const uint8_t> external_schema,
    omnibuf::DecodeOptions opts = {}) {
  if (external_schema.empty()) {
    return omnibuf::decode_blind_json(packet, opts);
  }
  omnibuf::DecodeState state{opts, 0};
  auto ext_res = decode_external_schema_blob(external_schema, state);
  if (!ext_res) return omnibuf::Error{ext_res.error()};
  std::shared_ptr<const omnibuf::detail::BlindSchema> inherited;
  if (ext_res.value()) {
    auto root = std::make_shared<omnibuf::detail::BlindSchema>();
    root->local = std::move(ext_res.value());
    inherited = std::move(root);
  }
  auto obj = omnibuf::detail::decode_blind_with_schema(packet, inherited, 0, state);
  if (!obj) return omnibuf::Error{obj.error()};
  return omnibuf::stringify_blind_json(obj.value());
}

// ============================================================================
// Zero-decode path parser & O(1) header-hop navigator
// ============================================================================

struct PathStep {
  uint32_t field_num = 0;
  std::string name;
  bool is_numeric = false;
};

[[nodiscard]] inline omnibuf::Result<void> append_path_string(std::string_view path,
                                                              std::vector<PathStep>& out) {
  if (path.empty()) {
    return omnibuf::Error{"omnibuf: empty field path"};
  }
  size_t start = 0;
  while (start <= path.size()) {
    const size_t dot = path.find('.', start);
    const std::string_view seg =
        (dot == std::string_view::npos) ? path.substr(start) : path.substr(start, dot - start);
    if (seg.empty()) {
      return omnibuf::Error{"omnibuf: empty segment in field path"};
    }
    bool all_digits = true;
    for (char c : seg) {
      if (c < '0' || c > '9') {
        all_digits = false;
        break;
      }
    }
    if (all_digits) {
      auto fnum = parse_field_number_str(seg);
      if (!fnum) {
        return omnibuf::Error{"omnibuf: invalid numeric field number in path"};
      }
      out.push_back(PathStep{*fnum, {}, true});
    } else {
      out.push_back(PathStep{0, std::string(seg), false});
    }
    if (out.size() > static_cast<size_t>(omnibuf::MAX_CONTAINER_DEPTH) + 1u) {
      return omnibuf::Error{"omnibuf: path depth exceeds max_depth"};
    }
    if (dot == std::string_view::npos) break;
    start = dot + 1;
  }
  return omnibuf::Result<void>::success();
}

namespace detail {

[[nodiscard]] inline omnibuf::Result<std::shared_ptr<omnibuf::SchemaMeta>> scan_local_field0(
    std::span<const uint8_t> msg,
    int depth,
    omnibuf::DecodeState& state) {
  std::shared_ptr<omnibuf::SchemaMeta> local;
  size_t pos = 0;
  const size_t n = msg.size();
  while (pos < n) {
    uint32_t fnum = 0;
    uint8_t wt = 0;
    const uint8_t b0 = msg[pos];
    if ((b0 & 1u) != 0) [[likely]] {
      fnum = static_cast<uint32_t>(b0 >> 5);
      wt = static_cast<uint8_t>((b0 >> 1) & 0x0Fu);
      ++pos;
    } else if ((b0 & 2u) != 0 && pos + 2 <= n) {
      const uint16_t u = static_cast<uint16_t>(omnibuf::read_u16_le(msg.data() + pos) >> 2);
      fnum = static_cast<uint32_t>(u >> 4);
      wt = static_cast<uint8_t>(u & 0x0Fu);
      pos += 2;
    } else {
      const auto [tag, tn] = omnibuf::decode_varint(msg.subspan(pos));
      if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
        return omnibuf::Error{"omnibuf: corrupt or truncated tag"};
      }
      fnum = static_cast<uint32_t>(tag >> 4);
      wt = static_cast<uint8_t>(tag & 0x0Fu);
      pos += tn;
    }
    if (fnum == 0) {
      if (wt != omnibuf::WireSubMsg) {
        return omnibuf::Error{"omnibuf: Field #0 must have WireSubMsg wire type (12)"};
      }
      auto f0_body = omnibuf::read_len_slice(msg, pos, 0);
      if (!f0_body) return omnibuf::Error{f0_body.error()};
      auto meta = omnibuf::decode_schema_meta(f0_body.value().slice, depth + 1, state);
      if (!meta) return omnibuf::Error{meta.error()};
      omnibuf::merge_schema_meta_in_place(local, std::move(meta.value()));
      pos = f0_body.value().next_pos;
    } else {
      const auto sk = omnibuf::fast_skip_value(msg, pos, wt);
      if (!sk.ok) return omnibuf::Error{"omnibuf: truncated or corrupt field payload"};
      pos = sk.next_pos;
    }
  }
  return local;
}

[[nodiscard]] inline uint32_t resolve_name_in_schema(
    const std::shared_ptr<const omnibuf::detail::BlindSchema>& schema,
    std::string_view name) {
  for (const omnibuf::detail::BlindSchema* s = schema.get(); s != nullptr; s = s->parent.get()) {
    if (!s->local) continue;
    for (const auto& [fnum, fname] : s->local->fields) {
      if (fname == name && schema->field_name(fnum) == name) {
        return fnum;
      }
    }
  }
  if (auto explicit_num = parse_explicit_field_name(name, false)) {
    if (!schema || schema->field_name(*explicit_num).empty()) {
      return *explicit_num;
    }
  }
  return 0;
}

struct SubmsgHopResult {
  std::span<const uint8_t> single{};
  std::vector<uint8_t> merged{};
  bool found = false;
  bool is_merged = false;
  bool packet_valid = false;
};

// O(1) header-hop submessage locator for a single message level.
// Handles split WireSubMsg merging and ensures the last occurrence of target_field is WireSubMsg.
[[nodiscard]] inline SubmsgHopResult hop_to_submsg(std::span<const uint8_t> packet,
                                                   uint32_t target_field) {
  SubmsgHopResult out{};
  const size_t n = packet.size();
  const uint8_t* const base = packet.data();
  size_t pos = 0;
  size_t sub_count = 0;
  bool last_was_submsg = false;

  while (pos < n) {
    uint32_t fnum = 0;
    uint8_t wt = 0;
    const uint8_t b0 = base[pos];
    if ((b0 & 1u) != 0) [[likely]] {
      fnum = static_cast<uint32_t>(b0 >> 5);
      wt = static_cast<uint8_t>((b0 >> 1) & 0x0Fu);
      ++pos;
    } else if ((b0 & 2u) != 0 && pos + 2 <= n) {
      const uint16_t u = static_cast<uint16_t>(omnibuf::read_u16_le(base + pos) >> 2);
      fnum = static_cast<uint32_t>(u >> 4);
      wt = static_cast<uint8_t>(u & 0x0Fu);
      pos += 2;
    } else {
      const auto [tag, tn] = omnibuf::decode_varint(packet.subspan(pos));
      if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) return {};
      fnum = static_cast<uint32_t>(tag >> 4);
      wt = static_cast<uint8_t>(tag & 0x0Fu);
      pos += tn;
    }

    if (fnum == 0 && wt != omnibuf::WireSubMsg) return {};

    if (fnum == target_field) {
      if (wt == omnibuf::WireSubMsg) {
        const auto sl = omnibuf::read_len_slice_fast(packet, pos, 0);
        if (!sl) return {};
        if (sub_count == 0) {
          out.single = sl.span();
          sub_count = 1;
        } else {
          if (sub_count == 1) {
            out.merged.assign(out.single.begin(), out.single.end());
            out.single = {};
            out.is_merged = true;
          }
          out.merged.insert(out.merged.end(), sl.ptr, sl.ptr + sl.len);
          ++sub_count;
        }
        last_was_submsg = true;
        pos = sl.next_pos;
        continue;
      }
      // Overwritten by non-submsg wire type.
      last_was_submsg = false;
      sub_count = 0;
      out.single = {};
      out.merged.clear();
      out.is_merged = false;
    }

    const auto sk = omnibuf::fast_skip_value(packet, pos, wt);
    if (!sk.ok) return {};
    pos = sk.next_pos;
  }

  out.packet_valid = true;
  out.found = last_was_submsg && sub_count > 0;
  return out;
}

}  // namespace detail

struct ResolvedParent {
  std::span<const uint8_t> msg;
  std::vector<uint8_t> owned_buf;  // only populated when merging split submessages
  uint32_t leaf_field_num = 0;
  std::shared_ptr<const omnibuf::detail::BlindSchema> active_schema;
  bool found = false;
};

[[nodiscard]] inline omnibuf::Result<ResolvedParent> navigate_to_leaf_parent(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  if (steps.empty()) {
    return omnibuf::Error{"omnibuf: empty field path"};
  }
  if (steps.size() > static_cast<size_t>(omnibuf::MAX_CONTAINER_DEPTH) + 1u) {
    return omnibuf::Error{"omnibuf: path depth exceeds max_depth"};
  }

  bool any_named = false;
  for (const auto& s : steps) {
    if (!s.is_numeric) {
      any_named = true;
      break;
    }
  }

  ResolvedParent out{};
  out.msg = packet;
  omnibuf::DecodeState state{};

  if (!external_schema.empty()) {
    if (any_named) {
      auto ext_res = decode_external_schema_blob(external_schema, state);
      if (!ext_res) return omnibuf::Error{ext_res.error()};
      if (ext_res.value()) {
        auto node = std::make_shared<omnibuf::detail::BlindSchema>();
        node->local = std::move(ext_res.value());
        out.active_schema = std::move(node);
      }
    } else {
      auto val_res = validate_external_schema_blob(external_schema, state);
      if (!val_res) return omnibuf::Error{val_res.error()};
    }
  }

  auto load_schema_if_needed = [&](std::span<const uint8_t> cur_msg, int depth) -> omnibuf::Result<void> {
    if (!any_named) return omnibuf::Result<void>::success();
    auto local_res = detail::scan_local_field0(cur_msg, depth, state);
    if (!local_res) return omnibuf::Error{local_res.error()};
    if (local_res.value()) {
      auto node = std::make_shared<omnibuf::detail::BlindSchema>();
      node->local = std::move(local_res.value());
      node->parent = out.active_schema;
      out.active_schema = std::move(node);
    }
    return omnibuf::Result<void>::success();
  };

  for (size_t i = 0; i < steps.size(); ++i) {
    const int depth = static_cast<int>(i);
    if (auto sr = load_schema_if_needed(out.msg, depth); !sr) {
      return omnibuf::Error{sr.error()};
    }

    uint32_t fnum = 0;
    if (steps[i].is_numeric) {
      fnum = steps[i].field_num;
    } else {
      fnum = detail::resolve_name_in_schema(out.active_schema, steps[i].name);
      if (fnum == 0) {
        out.found = false;
        return out;
      }
    }

    if (i + 1 == steps.size()) {
      out.leaf_field_num = fnum;
      out.found = true;
      return out;
    }

    auto hop = detail::hop_to_submsg(out.msg, fnum);
    if (!hop.packet_valid) {
      return omnibuf::Error{"omnibuf: corrupt packet while traversing path"};
    }
    if (!hop.found) {
      out.found = false;
      return out;
    }

    if (hop.is_merged) {
      out.owned_buf = std::move(hop.merged);
      out.msg = out.owned_buf;
    } else {
      out.msg = hop.single;
    }

    if (any_named) {
      out.active_schema = omnibuf::detail::BlindSchema::child_of(out.active_schema, fnum);
    }
  }
  return out;
}

// ============================================================================
// Ultra-fast zero-allocation wire walker & Field #0 path cache
// ============================================================================

inline constexpr size_t kMaxPathDepth = static_cast<size_t>(omnibuf::MAX_CONTAINER_DEPTH) + 1u;

enum class FastLocateStatus : uint8_t {
  Found = 0,
  NotFound = 1,
  NeedSlowPath = 2,
  Corrupt = 3,
};

struct FastLeafResult {
  const uint8_t* ptr = nullptr;  // for wt >= 10: body ptr; for scalars: value ptr
  uint64_t len_and_meta = 0;     // bits 0..55: len, bits 56..59: wire_type, bits 60..63: status

  static constexpr FastLeafResult make(const uint8_t* p,
                                       size_t l,
                                       uint8_t wt,
                                       FastLocateStatus st) noexcept {
    return {p, (static_cast<uint64_t>(l) & 0x00FFFFFFFFFFFFFFULL) |
                   (static_cast<uint64_t>(wt & 0x0Fu) << 56) |
                   (static_cast<uint64_t>(static_cast<uint8_t>(st)) << 60)};
  }

  static constexpr FastLeafResult from_status(FastLocateStatus st) noexcept {
    return {nullptr, static_cast<uint64_t>(static_cast<uint8_t>(st)) << 60};
  }

  [[nodiscard]] constexpr size_t len() const noexcept {
    return static_cast<size_t>(len_and_meta & 0x00FFFFFFFFFFFFFFULL);
  }
  [[nodiscard]] constexpr uint8_t wire_type() const noexcept {
    return static_cast<uint8_t>((len_and_meta >> 56) & 0x0Fu);
  }
  [[nodiscard]] constexpr FastLocateStatus status() const noexcept {
    return static_cast<FastLocateStatus>(len_and_meta >> 60);
  }
};
static_assert(sizeof(FastLeafResult) == 16, "FastLeafResult must fit in 2 registers");

namespace fast {

struct SlowTagResult {
  const uint8_t* next_p;  // nullptr on corrupt
  uint64_t tag;           // (fnum << 4) | wt
};

[[nodiscard]] OMNIBUF_ALWAYS_INLINE inline SlowTagResult decode_tag_inline(
    const uint8_t* p,
    const uint8_t* end) noexcept {
  const uint8_t b0 = *p;
  if ((b0 & 1u) != 0u) {
    return {p + 1, static_cast<uint64_t>(b0 >> 1)};
  }
  if ((b0 & 4u) != 0u) {
    if (static_cast<size_t>(end - p) < 4u) return {nullptr, 0};
    return {p + 4, static_cast<uint64_t>(omnibuf::read_u32_le(p) >> 3)};
  }
  if (b0 == 0u) {
    if (static_cast<size_t>(end - p) < 9u) return {nullptr, 0};
    const uint64_t tag = omnibuf::read_u64_le(p + 1);
    if ((tag >> 4) > omnibuf::MAX_FIELD_NUMBER) return {nullptr, 0};
    return {p + 9, tag};
  }
  return {nullptr, 0};
}

struct SliceSpan {
  const uint8_t* body;  // nullptr on corrupt
  size_t len;           // next cursor is body + len
};

[[nodiscard]] OMNIBUF_ALWAYS_INLINE inline SliceSpan read_len_slice_inline(
    const uint8_t* p,
    const uint8_t* end) noexcept {
  if (p >= end) return {nullptr, 0};
  const uint8_t b0 = *p;
  size_t len = 0;
  if ((b0 & 1u) != 0u) {
    len = static_cast<size_t>(b0 >> 1);
    ++p;
  } else if ((b0 & 4u) != 0u) {
    if (static_cast<size_t>(end - p) < 4u) return {nullptr, 0};
    len = static_cast<size_t>(omnibuf::read_u32_le(p) >> 3);
    p += 4;
  } else if (b0 == 0u) {
    if (static_cast<size_t>(end - p) < 9u) return {nullptr, 0};
    const uint64_t v = omnibuf::read_u64_le(p + 1);
    p += 9;
    if (v > static_cast<uint64_t>(end - p)) return {nullptr, 0};
    return {p, static_cast<size_t>(v)};
  } else {
    return {nullptr, 0};
  }
  if (len > static_cast<size_t>(end - p)) return {nullptr, 0};
  return {p, len};
}

[[nodiscard]] OMNIBUF_ALWAYS_INLINE inline SliceSpan fast_read_len_slice(
    const uint8_t* p,
    const uint8_t* end) noexcept {
  const size_t rem = static_cast<size_t>(end - p);
  if (rem >= 2u) [[likely]] {
    // Unconditional 2-byte load (safe since rem >= 2) enables branchless 1B/2B csel decode.
    const uint32_t raw16 = omnibuf::read_u16_le(p);
    if ((raw16 & 3u) != 0u) [[likely]] {
      const uint32_t is1 = raw16 & 1u;
      const size_t len =
          is1 ? static_cast<size_t>((raw16 & 0xFFu) >> 1) : static_cast<size_t>(raw16 >> 2);
      const size_t hdr = 2u - is1;
      if (len > rem - hdr) [[unlikely]] return {nullptr, 0};
      return {p + hdr, len};
    }
  }
  return read_len_slice_inline(p, end);
}

[[nodiscard]] OMNIBUF_ALWAYS_INLINE inline uint64_t decode_varint_exact(const uint8_t* p,
                                                                        size_t w) noexcept {
  if (w == 1u) return static_cast<uint64_t>(*p >> 1);
  if (w == 2u) return static_cast<uint64_t>(omnibuf::read_u16_le(p) >> 2);
  if (w == 4u) return static_cast<uint64_t>(omnibuf::read_u32_le(p) >> 3);
  return omnibuf::read_u64_le(p + 1);
}

// Fast inline byte-equality check (avoids PLT/libc memcmp call overhead on cached Field #0 hits).
[[nodiscard]] OMNIBUF_ALWAYS_INLINE inline bool bytes_equal_fast(const uint8_t* a,
                                                                 const uint8_t* b,
                                                                 size_t n) noexcept {
#if (defined(__aarch64__) || defined(_M_ARM64)) && defined(__ARM_NEON)
  if (n >= 64u) [[likely]] {
    size_t i = 0;
    while (i + 64u <= n) {
      const uint8x16_t d0 = veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i));
      const uint8x16_t d1 = veorq_u8(vld1q_u8(a + i + 16), vld1q_u8(b + i + 16));
      const uint8x16_t d2 = veorq_u8(vld1q_u8(a + i + 32), vld1q_u8(b + i + 32));
      const uint8x16_t d3 = veorq_u8(vld1q_u8(a + i + 48), vld1q_u8(b + i + 48));
      const uint8x16_t acc = vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3));
      if (vmaxvq_u8(acc) != 0u) [[unlikely]] return false;
      i += 64u;
    }
    // Overlapping tail comparison for the final 64 bytes (safe since n >= 64).
    const size_t t = n - 64u;
    const uint8x16_t d0 = veorq_u8(vld1q_u8(a + t), vld1q_u8(b + t));
    const uint8x16_t d1 = veorq_u8(vld1q_u8(a + t + 16), vld1q_u8(b + t + 16));
    const uint8x16_t d2 = veorq_u8(vld1q_u8(a + t + 32), vld1q_u8(b + t + 32));
    const uint8x16_t d3 = veorq_u8(vld1q_u8(a + t + 48), vld1q_u8(b + t + 48));
    return vmaxvq_u8(vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3))) == 0u;
  }
  if (n >= 16u) {
    size_t i = 0;
    while (i + 16u <= n) {
      if (vmaxvq_u8(veorq_u8(vld1q_u8(a + i), vld1q_u8(b + i))) != 0u) return false;
      i += 16u;
    }
    const size_t t = n - 16u;
    return vmaxvq_u8(veorq_u8(vld1q_u8(a + t), vld1q_u8(b + t))) == 0u;
  }
#endif
  return std::memcmp(a, b, n) == 0;
}

// Tight zero-alloc, true leaf-function, register-resident numeric wire walker over raw bytes.
// - RejectField0 = true: starts level 0 at level0_start (skipping already-matched leading Field #0)
//   and returns NeedSlowPath if any additional Field #0 appears at any traversed level.
// - LeafMergeSubmsg = true: returns NeedSlowPath if the leaf target has split WireSubMsg segments.
template <bool RejectField0, bool LeafMergeSubmsg = false>
[[nodiscard]] inline FastLeafResult fast_locate_numeric_leaf(const uint8_t* data,
                                                             size_t data_len,
                                                             size_t level0_start,
                                                             const uint32_t* ids,
                                                             size_t depth) noexcept {
  const uint8_t* cur_end = data + data_len;
  const uint8_t* p = data + level0_start;

  // Traverse parent submessage levels: 0 .. depth - 2
  for (size_t lvl = 0; lvl + 1u < depth; ++lvl) {
    const uint32_t target = ids[lvl];
    const uint8_t* sub_ptr = nullptr;
    size_t sub_len = 0;
    uint32_t sub_count = 0;

    while (p < cur_end) {
      uint32_t fnum = 0;
      uint8_t wt = 0;
      if (static_cast<size_t>(cur_end - p) >= 2u) [[likely]] {
        const uint32_t raw16 = omnibuf::read_u16_le(p);
        if ((raw16 & 3u) != 0u) [[likely]] {
          const uint32_t is1 = raw16 & 1u;
          const uint32_t tag = is1 ? ((raw16 & 0xFFu) >> 1) : (raw16 >> 2);
          fnum = tag >> 4;
          wt = static_cast<uint8_t>(tag & 0x0Fu);
          p += 2u - is1;
        } else {
          const auto st = decode_tag_inline(p, cur_end);
          if (st.next_p == nullptr) [[unlikely]] {
            return FastLeafResult::from_status(FastLocateStatus::Corrupt);
          }
          p = st.next_p;
          fnum = static_cast<uint32_t>(st.tag >> 4);
          wt = static_cast<uint8_t>(st.tag & 0x0Fu);
        }
      } else {
        const auto st = decode_tag_inline(p, cur_end);
        if (st.next_p == nullptr) [[unlikely]] {
          return FastLeafResult::from_status(FastLocateStatus::Corrupt);
        }
        p = st.next_p;
        fnum = static_cast<uint32_t>(st.tag >> 4);
        wt = static_cast<uint8_t>(st.tag & 0x0Fu);
      }

      if (fnum == 0u) [[unlikely]] {
        if constexpr (RejectField0) {
          return FastLeafResult::from_status(FastLocateStatus::NeedSlowPath);
        } else {
          if (wt != omnibuf::WireSubMsg) [[unlikely]] {
            return FastLeafResult::from_status(FastLocateStatus::Corrupt);
          }
        }
      }

      if (wt >= 10u) {
        const auto sl = fast_read_len_slice(p, cur_end);
        if (sl.body == nullptr) [[unlikely]] {
          return FastLeafResult::from_status(FastLocateStatus::Corrupt);
        }
        p = sl.body + sl.len;
        if (fnum == target) [[unlikely]] {
          if (wt == omnibuf::WireSubMsg) [[likely]] {
            if (sub_count != 0u) [[unlikely]] {
              return FastLeafResult::from_status(FastLocateStatus::NeedSlowPath);
            }
            sub_ptr = sl.body;
            sub_len = sl.len;
            sub_count = 1u;
          } else {
            sub_count = 0u;
          }
        }
      } else {
        if (fnum == target) [[unlikely]] sub_count = 0u;
        size_t sz = 0;
        if (p < cur_end) [[likely]] {
          const uint8_t vb = *p;
          const uint32_t vw =
              static_cast<uint32_t>((0x0102010401020109ULL >> ((vb & 7u) * 8u)) & 0xFFu);
          const bool bad_varint = (wt <= 1u) && (vw == 9u) && (vb != 0u);
          const uint32_t fw = (wt < 4u) ? 0u : (4u << (wt & 1u));
          sz = (wt <= 1u) ? vw : fw;
          if (bad_varint || static_cast<size_t>(cur_end - p) < sz) [[unlikely]] {
            return FastLeafResult::from_status(FastLocateStatus::Corrupt);
          }
        } else {
          if (wt != omnibuf::WireBoolFalse && wt != omnibuf::WireBoolTrue) [[unlikely]] {
            return FastLeafResult::from_status(FastLocateStatus::Corrupt);
          }
        }
        p += sz;
      }
    }

    if (sub_count == 0u) {
      return FastLeafResult::from_status(FastLocateStatus::NotFound);
    }
    p = sub_ptr;
    cur_end = sub_ptr + sub_len;
  }

  // Final leaf level: depth - 1
  const uint32_t target = ids[depth - 1u];
  const uint8_t* found_ptr = nullptr;
  size_t found_len = 0;
  uint8_t found_wt = 0;
  bool found = false;

  while (p < cur_end) {
    uint32_t fnum = 0;
    uint8_t wt = 0;
    if (static_cast<size_t>(cur_end - p) >= 2u) [[likely]] {
      const uint32_t raw16 = omnibuf::read_u16_le(p);
      if ((raw16 & 3u) != 0u) [[likely]] {
        const uint32_t is1 = raw16 & 1u;
        const uint32_t tag = is1 ? ((raw16 & 0xFFu) >> 1) : (raw16 >> 2);
        fnum = tag >> 4;
        wt = static_cast<uint8_t>(tag & 0x0Fu);
        p += 2u - is1;
      } else {
        const auto st = decode_tag_inline(p, cur_end);
        if (st.next_p == nullptr) [[unlikely]] {
          return FastLeafResult::from_status(FastLocateStatus::Corrupt);
        }
        p = st.next_p;
        fnum = static_cast<uint32_t>(st.tag >> 4);
        wt = static_cast<uint8_t>(st.tag & 0x0Fu);
      }
    } else {
      const auto st = decode_tag_inline(p, cur_end);
      if (st.next_p == nullptr) [[unlikely]] {
        return FastLeafResult::from_status(FastLocateStatus::Corrupt);
      }
      p = st.next_p;
      fnum = static_cast<uint32_t>(st.tag >> 4);
      wt = static_cast<uint8_t>(st.tag & 0x0Fu);
    }

    if (fnum == 0u) [[unlikely]] {
      if constexpr (RejectField0) {
        return FastLeafResult::from_status(FastLocateStatus::NeedSlowPath);
      } else {
        if (wt != omnibuf::WireSubMsg) [[unlikely]] {
          return FastLeafResult::from_status(FastLocateStatus::Corrupt);
        }
      }
    }

    if (wt >= 10u) {
      const auto sl = fast_read_len_slice(p, cur_end);
      if (sl.body == nullptr) [[unlikely]] {
        return FastLeafResult::from_status(FastLocateStatus::Corrupt);
      }
      p = sl.body + sl.len;
      if (fnum == target) [[unlikely]] {
        if constexpr (LeafMergeSubmsg) {
          if (wt == omnibuf::WireSubMsg && found && found_wt == omnibuf::WireSubMsg) [[unlikely]] {
            return FastLeafResult::from_status(FastLocateStatus::NeedSlowPath);
          }
        }
        found_ptr = sl.body;
        found_len = sl.len;
        found_wt = wt;
        found = true;
      }
    } else {
      size_t sz = 0;
      if (p < cur_end) [[likely]] {
        const uint8_t vb = *p;
        const uint32_t vw =
            static_cast<uint32_t>((0x0102010401020109ULL >> ((vb & 7u) * 8u)) & 0xFFu);
        const bool bad_varint = (wt <= 1u) && (vw == 9u) && (vb != 0u);
        const uint32_t fw = (wt < 4u) ? 0u : (4u << (wt & 1u));
        sz = (wt <= 1u) ? vw : fw;
        if (bad_varint || static_cast<size_t>(cur_end - p) < sz) [[unlikely]] {
          return FastLeafResult::from_status(FastLocateStatus::Corrupt);
        }
      } else {
        if (wt != omnibuf::WireBoolFalse && wt != omnibuf::WireBoolTrue) [[unlikely]] {
          return FastLeafResult::from_status(FastLocateStatus::Corrupt);
        }
      }
      if (fnum == target) [[unlikely]] {
        found_ptr = p;
        found_len = sz;
        found_wt = wt;
        found = true;
      }
      p += sz;
    }
  }

  if (!found) {
    return FastLeafResult::from_status(FastLocateStatus::NotFound);
  }
  return FastLeafResult::make(found_ptr, found_len, found_wt, FastLocateStatus::Found);
}

// Resolves a named/hybrid path directly over a raw Field #0 SchemaMeta wire slice with zero heap
// allocations on normal schemas (falling back to full SchemaMeta decode only if duplicate keys or
// multiple Field #2/#3 blocks occur within a single SchemaMeta level).
inline void resolve_path_in_raw_field0(std::span<const uint8_t> f0_body,
                                       std::span<const PathStep> steps,
                                       uint32_t* out_ids,
                                       bool& out_resolved,
                                       bool& out_corrupt) {
  out_resolved = false;
  out_corrupt = false;
  omnibuf::DecodeState state{};
  auto valid = omnibuf::validate_field0_slice(f0_body, 1, state);
  if (!valid) {
    out_corrupt = true;
    return;
  }

  bool need_full_decode = false;
  std::span<const uint8_t> cur_meta = f0_body;

  for (size_t i = 0; i < steps.size(); ++i) {
    uint32_t fnum = 0;
    if (steps[i].is_numeric) {
      fnum = steps[i].field_num;
    } else {
      const std::string_view target_name = steps[i].name;
      const auto explicit_num = parse_explicit_field_name(target_name, false);
      uint32_t best_fnum = std::numeric_limits<uint32_t>::max();
      bool explicit_shadowed = false;
      size_t f2_blocks = 0;

      const uint8_t* p = cur_meta.data();
      const uint8_t* end = p + cur_meta.size();
      while (p < end) {
        uint32_t mfnum = 0;
        uint8_t mwt = 0;
        if (static_cast<size_t>(end - p) >= 2u && (*p & 3u) != 0u) {
          const uint32_t raw16 = omnibuf::read_u16_le(p);
          const uint32_t is1 = raw16 & 1u;
          const uint32_t tag = is1 ? ((raw16 & 0xFFu) >> 1) : (raw16 >> 2);
          mfnum = tag >> 4;
          mwt = static_cast<uint8_t>(tag & 0x0Fu);
          p += 2u - is1;
        } else {
          const auto st = decode_tag_inline(p, end);
          if (st.next_p == nullptr) {
            out_corrupt = true;
            return;
          }
          p = st.next_p;
          mfnum = static_cast<uint32_t>(st.tag >> 4);
          mwt = static_cast<uint8_t>(st.tag & 0x0Fu);
        }
        if (mfnum == 2u) {
          ++f2_blocks;
          if (f2_blocks > 1u) {
            need_full_decode = true;
            break;
          }
          const auto msl = fast_read_len_slice(p, end);
          if (msl.body == nullptr || msl.len < 3u) {
            out_corrupt = true;
            return;
          }
          p = msl.body + msl.len;
          const auto hdr = omnibuf::parse_map_header({msl.body, msl.len});
          if (!hdr.ok) {
            out_corrupt = true;
            return;
          }
          const uint8_t* mp = msl.body + hdr.pos;
          const uint8_t* mend = msl.body + msl.len;
          uint32_t prev_k = 0;
          for (size_t e = 0; e < hdr.count; ++e) {
            uint64_t k64 = 0;
            size_t mpos = static_cast<size_t>(mp - msl.body);
            if (!omnibuf::read_varint_fast(msl.body, msl.len, mpos, k64)) {
              out_corrupt = true;
              return;
            }
            mp = msl.body + mpos;
            const uint32_t k = static_cast<uint32_t>(k64);
            if (k <= prev_k) {
              need_full_decode = true;
              break;
            }
            prev_k = k;
            const auto ssl = fast_read_len_slice(mp, mend);
            if (ssl.body == nullptr) {
              out_corrupt = true;
              return;
            }
            mp = ssl.body + ssl.len;
            const std::string_view fname(reinterpret_cast<const char*>(ssl.body), ssl.len);
            if (fname == target_name && k < best_fnum) {
              best_fnum = k;
            }
            if (explicit_num.has_value() && k == *explicit_num) {
              explicit_shadowed = true;
            }
          }
          if (need_full_decode) break;
        } else {
          const auto sk = omnibuf::fast_skip_value(cur_meta, static_cast<size_t>(p - cur_meta.data()), mwt);
          if (!sk.ok) {
            out_corrupt = true;
            return;
          }
          p = cur_meta.data() + sk.next_pos;
        }
      }
      if (need_full_decode) break;

      if (best_fnum != std::numeric_limits<uint32_t>::max()) {
        fnum = best_fnum;
      } else if (explicit_num.has_value() && !explicit_shadowed) {
        fnum = *explicit_num;
      } else {
        out_resolved = false;
        return;
      }
    }

    out_ids[i] = fnum;

    if (i + 1u < steps.size() && !cur_meta.empty()) {
      std::span<const uint8_t> child_meta{};
      size_t f3_blocks = 0;
      const uint8_t* p = cur_meta.data();
      const uint8_t* end = p + cur_meta.size();
      while (p < end) {
        uint32_t mfnum = 0;
        uint8_t mwt = 0;
        if (static_cast<size_t>(end - p) >= 2u && (*p & 3u) != 0u) {
          const uint32_t raw16 = omnibuf::read_u16_le(p);
          const uint32_t is1 = raw16 & 1u;
          const uint32_t tag = is1 ? ((raw16 & 0xFFu) >> 1) : (raw16 >> 2);
          mfnum = tag >> 4;
          mwt = static_cast<uint8_t>(tag & 0x0Fu);
          p += 2u - is1;
        } else {
          const auto st = decode_tag_inline(p, end);
          if (st.next_p == nullptr) {
            out_corrupt = true;
            return;
          }
          p = st.next_p;
          mfnum = static_cast<uint32_t>(st.tag >> 4);
          mwt = static_cast<uint8_t>(st.tag & 0x0Fu);
        }
        if (mfnum == 3u) {
          ++f3_blocks;
          if (f3_blocks > 1u) {
            need_full_decode = true;
            break;
          }
          const auto msl = fast_read_len_slice(p, end);
          if (msl.body == nullptr || msl.len < 3u) {
            out_corrupt = true;
            return;
          }
          p = msl.body + msl.len;
          const auto hdr = omnibuf::parse_map_header({msl.body, msl.len});
          if (!hdr.ok) {
            out_corrupt = true;
            return;
          }
          const uint8_t* mp = msl.body + hdr.pos;
          const uint8_t* mend = msl.body + msl.len;
          uint32_t prev_k = 0;
          for (size_t e = 0; e < hdr.count; ++e) {
            uint64_t k64 = 0;
            size_t mpos = static_cast<size_t>(mp - msl.body);
            if (!omnibuf::read_varint_fast(msl.body, msl.len, mpos, k64)) {
              out_corrupt = true;
              return;
            }
            mp = msl.body + mpos;
            const uint32_t k = static_cast<uint32_t>(k64);
            if (k <= prev_k) {
              need_full_decode = true;
              break;
            }
            prev_k = k;
            const auto csl = fast_read_len_slice(mp, mend);
            if (csl.body == nullptr) {
              out_corrupt = true;
              return;
            }
            mp = csl.body + csl.len;
            if (k == fnum) {
              child_meta = {csl.body, csl.len};
            }
          }
          if (need_full_decode) break;
        } else {
          const auto sk = omnibuf::fast_skip_value(cur_meta, static_cast<size_t>(p - cur_meta.data()), mwt);
          if (!sk.ok) {
            out_corrupt = true;
            return;
          }
          p = cur_meta.data() + sk.next_pos;
        }
      }
      if (need_full_decode) break;
      cur_meta = child_meta;
    }
  }

  if (!need_full_decode) {
    out_resolved = true;
    return;
  }

  // Fallback for multi-block or duplicate-key SchemaMeta.
  omnibuf::DecodeState dec_state{};
  auto meta_res = omnibuf::decode_schema_meta(f0_body, 1, dec_state);
  if (!meta_res) {
    out_corrupt = true;
    return;
  }
  auto active = std::make_shared<omnibuf::detail::BlindSchema>();
  active->local = std::move(meta_res.value());
  std::shared_ptr<const omnibuf::detail::BlindSchema> cur_schema = std::move(active);
  for (size_t i = 0; i < steps.size(); ++i) {
    uint32_t fnum = 0;
    if (steps[i].is_numeric) {
      fnum = steps[i].field_num;
    } else {
      fnum = detail::resolve_name_in_schema(cur_schema, steps[i].name);
      if (fnum == 0u) {
        out_resolved = false;
        return;
      }
    }
    out_ids[i] = fnum;
    if (i + 1u < steps.size()) {
      cur_schema = omnibuf::detail::BlindSchema::child_of(cur_schema, fnum);
    }
  }
  out_resolved = true;
}

}  // namespace fast

// Per-statement cached path + Field #0 schema-to-numeric-path MRU cache (stored in SQLite auxdata).
struct Field0CacheSlot {
  static constexpr size_t kInlineCap = 512;
  size_t total_len = 0;  // 0 means empty slot; valid Field #0 prefix is always >= 2 bytes
  const uint8_t* raw_ptr = nullptr;
  bool resolved_ok = false;
  uint32_t resolved_ids[kMaxPathDepth]{};
  std::unique_ptr<uint8_t[]> heap_buf;
  uint8_t inline_buf[kInlineCap]{};

  void assign(const uint8_t* data,
              size_t f0_end,
              const uint32_t* ids,
              size_t depth,
              bool ok) {
    if (f0_end <= kInlineCap) {
      heap_buf.reset();
      std::memcpy(inline_buf, data, f0_end);
      raw_ptr = inline_buf;
    } else {
      heap_buf = std::make_unique<uint8_t[]>(f0_end);
      std::memcpy(heap_buf.get(), data, f0_end);
      raw_ptr = heap_buf.get();
    }
    total_len = f0_end;
    resolved_ok = ok;
    if (ok) {
      std::memcpy(resolved_ids, ids, depth * sizeof(uint32_t));
    }
  }

  void move_from(Field0CacheSlot& src, size_t depth) noexcept {
    total_len = src.total_len;
    resolved_ok = src.resolved_ok;
    if (resolved_ok) {
      std::memcpy(resolved_ids, src.resolved_ids, depth * sizeof(uint32_t));
    }
    if (src.heap_buf) {
      heap_buf = std::move(src.heap_buf);
      raw_ptr = heap_buf.get();
    } else if (total_len > 0) {
      heap_buf.reset();
      std::memcpy(inline_buf, src.inline_buf, total_len);
      raw_ptr = inline_buf;
    } else {
      heap_buf.reset();
      raw_ptr = nullptr;
    }
    src.total_len = 0;
    src.raw_ptr = nullptr;
    src.resolved_ok = false;
  }
};

struct Field0Cache {
  static constexpr size_t kSlots = 4;
  std::array<Field0CacheSlot, kSlots> slots{};
};

struct F0LookupResult {
  const uint32_t* ids = nullptr;
  size_t f0_end = 0;
  bool hit_resolved = false;
  bool corrupt = false;
};

struct CachedPath {
  int argc = 0;
  uint8_t depth = 0;
  bool all_numeric = true;
  bool ext_aux_retained = false;
  uint32_t numeric_ids[kMaxPathDepth]{};
  std::vector<PathStep> steps;
  std::unique_ptr<Field0Cache> f0_cache;

  void finalize(int call_argc) {
    argc = call_argc;
    depth = static_cast<uint8_t>(steps.size());
    all_numeric = true;
    for (size_t i = 0; i < steps.size(); ++i) {
      if (steps[i].is_numeric) {
        numeric_ids[i] = steps[i].field_num;
      } else {
        all_numeric = false;
      }
    }
    if (!all_numeric) {
      f0_cache = std::make_unique<Field0Cache>();
    }
  }

  [[nodiscard]] OMNIBUF_NOINLINE F0LookupResult lookup_f0_slow(const uint8_t* data,
                                                               const uint8_t* body_ptr,
                                                               size_t body_len,
                                                               size_t f0_end) {
    auto& slots = f0_cache->slots;
    // Check secondary MRU slots 1..kSlots-1
    for (size_t k = 1; k < Field0Cache::kSlots; ++k) {
      if (slots[k].total_len == f0_end && std::memcmp(data, slots[k].raw_ptr, f0_end) == 0) {
        // Promote slot k to slot 0
        Field0CacheSlot tmp;
        tmp.move_from(slots[k], depth);
        for (size_t j = k; j > 0; --j) {
          slots[j].move_from(slots[j - 1], depth);
        }
        slots[0].move_from(tmp, depth);
        return {slots[0].resolved_ids, f0_end, slots[0].resolved_ok, false};
      }
    }

    // Cache miss: validate and resolve path directly over raw Field #0 bytes
    uint32_t resolved_ids[kMaxPathDepth]{};
    bool resolved_ok = false;
    bool corrupt = false;
    fast::resolve_path_in_raw_field0({body_ptr, body_len}, steps, resolved_ids, resolved_ok, corrupt);
    if (corrupt) {
      return {nullptr, 0, false, true};
    }

    // Shift MRU slots right and insert new entry at slot 0
    for (size_t j = Field0Cache::kSlots - 1; j > 0; --j) {
      slots[j].move_from(slots[j - 1], depth);
    }
    slots[0].assign(data, f0_end, resolved_ids, depth, resolved_ok);
    return {slots[0].resolved_ids, f0_end, resolved_ok, false};
  }

  [[nodiscard]] OMNIBUF_ALWAYS_INLINE F0LookupResult lookup_f0(const uint8_t* data,
                                                               size_t len) {
    if (len < 2u || data[0] != 0x19u) [[unlikely]] {
      return {nullptr, 0, false, false};
    }
    const auto sl = fast::fast_read_len_slice(data + 1, data + len);
    if (sl.body == nullptr) [[unlikely]] {
      return {nullptr, 0, false, true};
    }
    const size_t f0_end = static_cast<size_t>((sl.body + sl.len) - data);
    const auto& s0 = f0_cache->slots[0];
    if (s0.total_len == f0_end && fast::bytes_equal_fast(data, s0.raw_ptr, f0_end)) [[likely]] {
      return {s0.resolved_ids, f0_end, s0.resolved_ok, false};
    }
    return lookup_f0_slow(data, sl.body, sl.len, f0_end);
  }

  [[nodiscard]] OMNIBUF_NOINLINE F0LookupResult lookup_ext_schema_slow(const uint8_t* schema_ptr,
                                                                       size_t schema_len) {
    if (!f0_cache) {
      f0_cache = std::make_unique<Field0Cache>();
    }
    auto& slots = f0_cache->slots;
    for (size_t k = 1; k < Field0Cache::kSlots; ++k) {
      if (slots[k].total_len == schema_len &&
          std::memcmp(schema_ptr, slots[k].raw_ptr, schema_len) == 0) {
        Field0CacheSlot tmp;
        tmp.move_from(slots[k], depth);
        for (size_t j = k; j > 0; --j) {
          slots[j].move_from(slots[j - 1], depth);
        }
        slots[0].move_from(tmp, depth);
        return {slots[0].resolved_ids, schema_len, slots[0].resolved_ok, false};
      }
    }

    bool single_canonical = false;
    std::span<const uint8_t> single_body{};
    if (schema_len >= 2u && schema_ptr[0] == 0x19u) {
      const auto sl = fast::fast_read_len_slice(schema_ptr + 1, schema_ptr + schema_len);
      if (sl.body != nullptr && (sl.body + sl.len) == (schema_ptr + schema_len)) {
        single_canonical = true;
        single_body = {sl.body, sl.len};
      }
    }

    uint32_t resolved_ids[kMaxPathDepth]{};
    bool resolved_ok = false;
    bool corrupt = false;

    if (all_numeric) {
      omnibuf::DecodeState state{};
      if (single_canonical) {
        if (!omnibuf::validate_field0_slice(single_body, 1, state)) {
          return {nullptr, 0, false, true};
        }
      } else {
        if (!validate_external_schema_blob({schema_ptr, schema_len}, state)) {
          return {nullptr, 0, false, true};
        }
      }
      std::memcpy(resolved_ids, numeric_ids, depth * sizeof(uint32_t));
      resolved_ok = true;
    } else if (single_canonical) {
      fast::resolve_path_in_raw_field0(single_body, steps, resolved_ids, resolved_ok, corrupt);
      if (corrupt) {
        return {nullptr, 0, false, true};
      }
    } else {
      omnibuf::DecodeState dec_state{};
      auto meta_res = decode_external_schema_blob({schema_ptr, schema_len}, dec_state);
      if (!meta_res) {
        return {nullptr, 0, false, true};
      }
      auto active = std::make_shared<omnibuf::detail::BlindSchema>();
      active->local = std::move(meta_res.value());
      std::shared_ptr<const omnibuf::detail::BlindSchema> cur_schema = std::move(active);
      resolved_ok = true;
      for (size_t i = 0; i < steps.size(); ++i) {
        uint32_t fnum = 0;
        if (steps[i].is_numeric) {
          fnum = steps[i].field_num;
        } else {
          fnum = detail::resolve_name_in_schema(cur_schema, steps[i].name);
          if (fnum == 0u) {
            resolved_ok = false;
            break;
          }
        }
        resolved_ids[i] = fnum;
        if (i + 1u < steps.size()) {
          cur_schema = omnibuf::detail::BlindSchema::child_of(cur_schema, fnum);
        }
      }
    }

    for (size_t j = Field0Cache::kSlots - 1; j > 0; --j) {
      slots[j].move_from(slots[j - 1], depth);
    }
    slots[0].assign(schema_ptr, schema_len, resolved_ids, depth, resolved_ok);
    return {slots[0].resolved_ids, schema_len, resolved_ok, false};
  }

  [[nodiscard]] OMNIBUF_ALWAYS_INLINE F0LookupResult lookup_ext_schema(const uint8_t* schema_ptr,
                                                                       size_t schema_len) {
    if (f0_cache != nullptr) [[likely]] {
      const auto& s0 = f0_cache->slots[0];
      if (s0.total_len == schema_len &&
          fast::bytes_equal_fast(schema_ptr, s0.raw_ptr, schema_len)) [[likely]] {
        return {s0.resolved_ids, schema_len, s0.resolved_ok, false};
      }
    }
    return lookup_ext_schema_slow(schema_ptr, schema_len);
  }
};

// Typed zero-decode extractors

[[nodiscard]] inline omnibuf::Result<std::optional<int64_t>> get_uint_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return std::optional<int64_t>{std::nullopt};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok) return std::optional<int64_t>{std::nullopt};

  uint64_t val = 0;
  switch (loc.wire_type) {
    case omnibuf::WireUint: {
      const auto [v, n] = omnibuf::decode_varint(loc.val_slice);
      if (n == 0) return omnibuf::Error{"omnibuf: truncated WireUint"};
      val = v;
      break;
    }
    case omnibuf::WireFixed32:
      if (loc.val_slice.size() < 4) return omnibuf::Error{"omnibuf: truncated WireFixed32"};
      val = omnibuf::read_u32_le(loc.val_slice.data());
      break;
    case omnibuf::WireFixed64:
      if (loc.val_slice.size() < 8) return omnibuf::Error{"omnibuf: truncated WireFixed64"};
      val = omnibuf::read_u64_le(loc.val_slice.data());
      break;
    default:
      return std::optional<int64_t>{std::nullopt};
  }
  if (val > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
    return omnibuf::Error{"omnibuf_get_uint: unsigned integer exceeds SQLite int64 range"};
  }
  return std::optional<int64_t>{static_cast<int64_t>(val)};
}

[[nodiscard]] inline omnibuf::Result<std::optional<int64_t>> get_int_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return std::optional<int64_t>{std::nullopt};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok) return std::optional<int64_t>{std::nullopt};

  switch (loc.wire_type) {
    case omnibuf::WireSint: {
      const auto [v, n] = omnibuf::decode_varint(loc.val_slice);
      if (n == 0) return omnibuf::Error{"omnibuf: truncated WireSint"};
      return std::optional<int64_t>{omnibuf::decode_zigzag(v)};
    }
    case omnibuf::WireSfixed32:
      if (loc.val_slice.size() < 4) return omnibuf::Error{"omnibuf: truncated WireSfixed32"};
      return std::optional<int64_t>{
          static_cast<int64_t>(static_cast<int32_t>(omnibuf::read_u32_le(loc.val_slice.data())))};
    case omnibuf::WireSfixed64:
      if (loc.val_slice.size() < 8) return omnibuf::Error{"omnibuf: truncated WireSfixed64"};
      return std::optional<int64_t>{static_cast<int64_t>(omnibuf::read_u64_le(loc.val_slice.data()))};
    default:
      return std::optional<int64_t>{std::nullopt};
  }
}

[[nodiscard]] inline omnibuf::Result<std::optional<double>> get_float_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return std::optional<double>{std::nullopt};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok) return std::optional<double>{std::nullopt};

  switch (loc.wire_type) {
    case omnibuf::WireFloat32:
      if (loc.val_slice.size() < 4) return omnibuf::Error{"omnibuf: truncated WireFloat32"};
      return std::optional<double>{
          static_cast<double>(omnibuf::bits_to_float32(omnibuf::read_u32_le(loc.val_slice.data())))};
    case omnibuf::WireFloat64:
      if (loc.val_slice.size() < 8) return omnibuf::Error{"omnibuf: truncated WireFloat64"};
      return std::optional<double>{
          omnibuf::bits_to_float64(omnibuf::read_u64_le(loc.val_slice.data()))};
    default:
      return std::optional<double>{std::nullopt};
  }
}

struct TextSpanResult {
  std::string_view view;
  std::vector<uint8_t> owner;  // keeps merged submsg alive if any
  bool found = false;
};

[[nodiscard]] inline omnibuf::Result<TextSpanResult> get_text_view_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return TextSpanResult{{}, {}, false};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok || loc.wire_type != omnibuf::WireString) {
    return TextSpanResult{{}, {}, false};
  }

  const auto sr = omnibuf::read_str_slice_fast(loc.val_slice, 0);
  if (!sr) return omnibuf::Error{sr.err};
  TextSpanResult out;
  out.owner = std::move(nav.value().owned_buf);
  out.view = std::string_view(reinterpret_cast<const char*>(sr.ptr), sr.len);
  out.found = true;
  return out;
}

[[nodiscard]] inline omnibuf::Result<std::optional<std::string>> get_text_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto res = get_text_view_path(packet, steps, external_schema);
  if (!res) return omnibuf::Error{res.error()};
  if (!res.value().found) return std::optional<std::string>{std::nullopt};
  return std::optional<std::string>{std::string(res.value().view)};
}

struct BytesSpanResult {
  std::span<const uint8_t> view;
  std::vector<uint8_t> owner;
  bool found = false;
};

[[nodiscard]] inline omnibuf::Result<BytesSpanResult> get_bytes_view_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return BytesSpanResult{{}, {}, false};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok || loc.wire_type != omnibuf::WireBytes) {
    return BytesSpanResult{{}, {}, false};
  }

  const auto br = omnibuf::read_len_slice_fast(loc.val_slice, 0, 0);
  if (!br) return omnibuf::Error{br.err};
  BytesSpanResult out;
  out.owner = std::move(nav.value().owned_buf);
  out.view = br.span();
  out.found = true;
  return out;
}

[[nodiscard]] inline omnibuf::Result<std::optional<std::vector<uint8_t>>> get_bytes_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto res = get_bytes_view_path(packet, steps, external_schema);
  if (!res) return omnibuf::Error{res.error()};
  if (!res.value().found) return std::optional<std::vector<uint8_t>>{std::nullopt};
  return std::optional<std::vector<uint8_t>>{
      std::vector<uint8_t>(res.value().view.begin(), res.value().view.end())};
}

[[nodiscard]] inline omnibuf::Result<std::optional<bool>> get_bool_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return std::optional<bool>{std::nullopt};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok) return std::optional<bool>{std::nullopt};

  if (loc.wire_type == omnibuf::WireBoolTrue) return std::optional<bool>{true};
  if (loc.wire_type == omnibuf::WireBoolFalse) return std::optional<bool>{false};
  return std::optional<bool>{std::nullopt};
}

[[nodiscard]] inline omnibuf::Result<std::optional<std::vector<uint8_t>>> get_submsg_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return std::optional<std::vector<uint8_t>>{std::nullopt};

  auto hop = detail::hop_to_submsg(nav.value().msg, nav.value().leaf_field_num);
  if (!hop.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!hop.found) return std::optional<std::vector<uint8_t>>{std::nullopt};
  if (hop.is_merged) return std::optional<std::vector<uint8_t>>{std::move(hop.merged)};
  return std::optional<std::vector<uint8_t>>{
      std::vector<uint8_t>(hop.single.begin(), hop.single.end())};
}

[[nodiscard]] inline omnibuf::Result<std::optional<const char*>> get_wire_type_path(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps,
    std::span<const uint8_t> external_schema = {}) {
  auto nav = navigate_to_leaf_parent(packet, steps, external_schema);
  if (!nav) return omnibuf::Error{nav.error()};
  if (!nav.value().found) return std::optional<const char*>{std::nullopt};

  const auto loc = omnibuf::locate_field_mask_fast(nav.value().msg, nav.value().leaf_field_num, 0xFFFFu);
  if (!loc.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
  if (!loc.ok) return std::optional<const char*>{std::nullopt};

  const char* name = wire_type_name(loc.wire_type);
  if (name == nullptr) return omnibuf::Error{"omnibuf: unknown wire type"};
  return std::optional<const char*>{name};
}

// ============================================================================
// In-place wire splicing (top-level fields)
// ============================================================================

[[nodiscard]] inline omnibuf::Result<uint32_t> resolve_splice_field_num(
    std::span<const uint8_t> packet,
    std::string_view field_spec) {
  if (auto num = parse_field_number_str(field_spec)) {
    return *num;
  }
  omnibuf::DecodeState state{};
  auto local_res = detail::scan_local_field0(packet, 0, state);
  if (!local_res) return omnibuf::Error{local_res.error()};
  std::shared_ptr<const omnibuf::detail::BlindSchema> schema;
  if (local_res.value()) {
    auto node = std::make_shared<omnibuf::detail::BlindSchema>();
    node->local = std::move(local_res.value());
    schema = std::move(node);
  }
  const uint32_t fnum = detail::resolve_name_in_schema(schema, field_spec);
  if (fnum == 0) {
    return omnibuf::Error{"omnibuf: field name not found in Field #0"};
  }
  return fnum;
}

template <typename EmitFn>
[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_single_field(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    EmitFn&& emit_fn) {
  if (field_num == 0 || field_num > omnibuf::MAX_FIELD_NUMBER) {
    return omnibuf::Error{"omnibuf: field number out of range (1..536870911)"};
  }
  std::vector<uint8_t> out;
  out.reserve(packet.size() + 32);
  const std::array<uint64_t, 1> dirty_words{uint64_t{1}};
  auto res = omnibuf::detail::splice_fields_ordinal_into_impl<true>(
      out, packet, std::span<const uint64_t>(dirty_words), 1,
      [field_num](uint32_t f) noexcept -> int64_t { return f == field_num ? 0 : -1; },
      [&emit_fn](std::vector<uint8_t>& dst, size_t) -> const char* { return emit_fn(dst); });
  if (!res) return omnibuf::Error{res.error()};
  return out;
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_uint(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    uint64_t val) {
  return splice_single_field(packet, field_num, [field_num, val](std::vector<uint8_t>& dst) -> const char* {
    omnibuf::append_tag(dst, field_num, omnibuf::WireUint);
    omnibuf::append_varint(dst, val);
    return nullptr;
  });
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_int(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    int64_t val) {
  return splice_single_field(packet, field_num, [field_num, val](std::vector<uint8_t>& dst) -> const char* {
    omnibuf::append_tag(dst, field_num, omnibuf::WireSint);
    omnibuf::append_varint(dst, omnibuf::encode_zigzag(val));
    return nullptr;
  });
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_float(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    double val) {
  return splice_single_field(packet, field_num, [field_num, val](std::vector<uint8_t>& dst) -> const char* {
    omnibuf::append_tag(dst, field_num, omnibuf::WireFloat64);
    omnibuf::append_u64_le(dst, omnibuf::float64_to_bits(val));
    return nullptr;
  });
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_text(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    std::string_view val) {
  if (!omnibuf::is_valid_utf8(val)) {
    return omnibuf::Error{"omnibuf: invalid UTF-8 in WireString"};
  }
  return splice_single_field(packet, field_num, [field_num, val](std::vector<uint8_t>& dst) -> const char* {
    omnibuf::append_tag(dst, field_num, omnibuf::WireString);
    omnibuf::append_varint(dst, val.size());
    dst.insert(dst.end(), val.begin(), val.end());
    return nullptr;
  });
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_bytes(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    std::span<const uint8_t> val) {
  return splice_single_field(packet, field_num, [field_num, val](std::vector<uint8_t>& dst) -> const char* {
    omnibuf::append_tag(dst, field_num, omnibuf::WireBytes);
    omnibuf::append_varint(dst, val.size());
    dst.insert(dst.end(), val.begin(), val.end());
    return nullptr;
  });
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_bool(
    std::span<const uint8_t> packet,
    uint32_t field_num,
    bool val) {
  return splice_single_field(packet, field_num, [field_num, val](std::vector<uint8_t>& dst) -> const char* {
    omnibuf::append_tag(dst, field_num, val ? omnibuf::WireBoolTrue : omnibuf::WireBoolFalse);
    return nullptr;
  });
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> splice_clear(
    std::span<const uint8_t> packet,
    uint32_t field_num) {
  return splice_single_field(packet, field_num,
                             [](std::vector<uint8_t>&) -> const char* { return nullptr; });
}

// ============================================================================
// RFC 8259 JSON parser & recursive JSON-to-OmniBuf v1 encoder (matching omnibuf-cli)
// ============================================================================

namespace json_codec {

struct JsonNull {};
struct JsonNumber {
  std::string raw;
};
struct JsonValue;
using JsonArray = std::vector<JsonValue>;
struct JsonObject {
  std::vector<std::pair<std::string, JsonValue>> fields;
};

struct JsonValue {
  std::variant<JsonNull, bool, JsonNumber, std::string, JsonArray, JsonObject> v;

  JsonValue() : v(JsonNull{}) {}
  template <typename T>
    requires(!std::same_as<std::remove_cvref_t<T>, JsonValue>)
  JsonValue(T&& val) : v(std::forward<T>(val)) {}  // NOLINT(google-explicit-constructor)
};

class Parser {
 public:
  explicit Parser(std::string_view input) : s_(input) {}

  [[nodiscard]] omnibuf::Result<JsonValue> parse() {
    if (!omnibuf::is_valid_utf8(s_)) {
      return omnibuf::Error{"omnibuf_from_json: input JSON is not valid UTF-8"};
    }
    skip_ws();
    auto val = parse_value(0);
    if (!val) return val;
    skip_ws();
    if (pos_ != s_.size()) {
      return omnibuf::Error{"omnibuf_from_json: unexpected trailing tokens in JSON"};
    }
    return val;
  }

 private:
  void skip_ws() noexcept {
    while (pos_ < s_.size()) {
      const char c = s_[pos_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static void append_utf8(std::string& dst, uint32_t cp) {
    if (cp <= 0x7Fu) {
      dst.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      dst.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      dst.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      dst.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      dst.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      dst.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      dst.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  [[nodiscard]] bool read_hex4(uint16_t& out) noexcept {
    if (pos_ + 4 > s_.size()) return false;
    uint16_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = s_[pos_++];
      uint16_t d = 0;
      if (c >= '0' && c <= '9') {
        d = static_cast<uint16_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        d = static_cast<uint16_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        d = static_cast<uint16_t>(c - 'A' + 10);
      } else {
        return false;
      }
      v = static_cast<uint16_t>((v << 4) | d);
    }
    out = v;
    return true;
  }

  [[nodiscard]] omnibuf::Result<std::string> parse_string() {
    if (pos_ >= s_.size() || s_[pos_] != '"') {
      return omnibuf::Error{"omnibuf_from_json: expected '\"'"};
    }
    ++pos_;
    std::string out;
    while (pos_ < s_.size()) {
      const unsigned char c = static_cast<unsigned char>(s_[pos_++]);
      if (c == '"') {
        return out;
      }
      if (c < 0x20u) {
        return omnibuf::Error{"omnibuf_from_json: unescaped control character in JSON string"};
      }
      if (c != '\\') {
        out.push_back(static_cast<char>(c));
        continue;
      }
      if (pos_ >= s_.size()) {
        return omnibuf::Error{"omnibuf_from_json: unterminated escape sequence"};
      }
      const char esc = s_[pos_++];
      switch (esc) {
        case '"':
          out.push_back('"');
          break;
        case '\\':
          out.push_back('\\');
          break;
        case '/':
          out.push_back('/');
          break;
        case 'b':
          out.push_back('\b');
          break;
        case 'f':
          out.push_back('\f');
          break;
        case 'n':
          out.push_back('\n');
          break;
        case 'r':
          out.push_back('\r');
          break;
        case 't':
          out.push_back('\t');
          break;
        case 'u': {
          uint16_t u1 = 0;
          if (!read_hex4(u1)) {
            return omnibuf::Error{"omnibuf_from_json: invalid \\uXXXX escape"};
          }
          if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
              return omnibuf::Error{"omnibuf_from_json: unpaired UTF-16 high surrogate"};
            }
            pos_ += 2;
            uint16_t u2 = 0;
            if (!read_hex4(u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
              return omnibuf::Error{"omnibuf_from_json: invalid UTF-16 low surrogate"};
            }
            const uint32_t cp =
                0x10000u + ((static_cast<uint32_t>(u1 - 0xD800u) << 10) | static_cast<uint32_t>(u2 - 0xDC00u));
            append_utf8(out, cp);
          } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
            return omnibuf::Error{"omnibuf_from_json: unpaired UTF-16 low surrogate"};
          } else {
            append_utf8(out, u1);
          }
          break;
        }
        default:
          return omnibuf::Error{"omnibuf_from_json: invalid escape sequence"};
      }
    }
    return omnibuf::Error{"omnibuf_from_json: unterminated JSON string"};
  }

  [[nodiscard]] omnibuf::Result<JsonValue> parse_number() {
    const size_t start = pos_;
    if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
    if (pos_ >= s_.size()) {
      return omnibuf::Error{"omnibuf_from_json: invalid JSON number"};
    }
    if (s_[pos_] == '0') {
      ++pos_;
    } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    } else {
      return omnibuf::Error{"omnibuf_from_json: invalid JSON number"};
    }
    if (pos_ < s_.size() && s_[pos_] == '.') {
      ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        return omnibuf::Error{"omnibuf_from_json: invalid fractional part in JSON number"};
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
      if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
        return omnibuf::Error{"omnibuf_from_json: invalid exponent in JSON number"};
      }
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    return JsonValue(JsonNumber{std::string(s_.substr(start, pos_ - start))});
  }

  [[nodiscard]] omnibuf::Result<JsonValue> parse_value(int depth) {
    if (depth > omnibuf::MAX_CONTAINER_DEPTH + 2) {
      return omnibuf::Error{"omnibuf_from_json: JSON nesting depth exceeds max_depth"};
    }
    skip_ws();
    if (pos_ >= s_.size()) {
      return omnibuf::Error{"omnibuf_from_json: unexpected end of JSON"};
    }
    const char c = s_[pos_];
    if (c == '{') {
      ++pos_;
      skip_ws();
      JsonObject obj;
      std::unordered_map<std::string, size_t> idx_by_key;
      if (pos_ < s_.size() && s_[pos_] == '}') {
        ++pos_;
        return JsonValue(std::move(obj));
      }
      while (true) {
        skip_ws();
        auto key_res = parse_string();
        if (!key_res) return omnibuf::Error{key_res.error()};
        skip_ws();
        if (pos_ >= s_.size() || s_[pos_] != ':') {
          return omnibuf::Error{"omnibuf_from_json: expected ':' after object key"};
        }
        ++pos_;
        auto val_res = parse_value(depth + 1);
        if (!val_res) return val_res;
        if (auto it = idx_by_key.find(key_res.value()); it != idx_by_key.end()) {
          obj.fields[it->second].second = std::move(val_res.value());
        } else {
          idx_by_key.emplace(key_res.value(), obj.fields.size());
          obj.fields.emplace_back(std::move(key_res.value()), std::move(val_res.value()));
        }
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ',') {
          ++pos_;
          continue;
        }
        if (pos_ < s_.size() && s_[pos_] == '}') {
          ++pos_;
          return JsonValue(std::move(obj));
        }
        return omnibuf::Error{"omnibuf_from_json: expected ',' or '}' in JSON object"};
      }
    }
    if (c == '[') {
      ++pos_;
      skip_ws();
      JsonArray arr;
      if (pos_ < s_.size() && s_[pos_] == ']') {
        ++pos_;
        return JsonValue(std::move(arr));
      }
      while (true) {
        auto elem_res = parse_value(depth + 1);
        if (!elem_res) return elem_res;
        arr.push_back(std::move(elem_res.value()));
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ',') {
          ++pos_;
          continue;
        }
        if (pos_ < s_.size() && s_[pos_] == ']') {
          ++pos_;
          return JsonValue(std::move(arr));
        }
        return omnibuf::Error{"omnibuf_from_json: expected ',' or ']' in JSON array"};
      }
    }
    if (c == '"') {
      auto str_res = parse_string();
      if (!str_res) return omnibuf::Error{str_res.error()};
      return JsonValue(std::move(str_res.value()));
    }
    if (c == 't' && s_.substr(pos_, 4) == "true") {
      pos_ += 4;
      return JsonValue(true);
    }
    if (c == 'f' && s_.substr(pos_, 5) == "false") {
      pos_ += 5;
      return JsonValue(false);
    }
    if (c == 'n' && s_.substr(pos_, 4) == "null") {
      pos_ += 4;
      return JsonValue(JsonNull{});
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number();
    }
    return omnibuf::Error{"omnibuf_from_json: unexpected token in JSON"};
  }

  std::string_view s_;
  size_t pos_ = 0;
};

struct ClassifiedNum {
  uint64_t u64 = 0;
  int64_t i64 = 0;
  double f64 = 0.0;
  uint8_t kind = 0;  // WireUint, WireSint, or WireFloat64
};

[[nodiscard]] inline omnibuf::Result<double> parse_double_classic(std::string_view s) {
  std::istringstream iss{std::string(s)};
  iss.imbue(std::locale::classic());
  double f = 0.0;
  iss >> f;
  if (iss.fail() || !iss.eof() || !std::isfinite(f)) {
    return omnibuf::Error{"omnibuf_from_json: numeric literal out of IEEE-754 float64 range"};
  }
  return f;
}

[[nodiscard]] inline omnibuf::Result<ClassifiedNum> classify_number(std::string_view s) {
  const bool has_float_syntax = (s.find_first_of(".eE") != std::string_view::npos);
  if (!has_float_syntax) {
    if (!s.empty() && s[0] != '-') {
      uint64_t u = 0;
      const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), u);
      if (ec == std::errc{} && ptr == s.data() + s.size()) {
        return ClassifiedNum{u, 0, 0.0, omnibuf::WireUint};
      }
    }
    int64_t iv = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), iv);
    if (ec == std::errc{} && ptr == s.data() + s.size()) {
      return ClassifiedNum{0, iv, 0.0, omnibuf::WireSint};
    }
  }
  auto f_res = parse_double_classic(s);
  if (!f_res) return omnibuf::Error{f_res.error()};
  return ClassifiedNum{0, 0, f_res.value(), omnibuf::WireFloat64};
}

[[nodiscard]] inline std::optional<std::vector<uint8_t>> decode_base64_literal(std::string_view s) {
  constexpr std::string_view kPrefix = "base64:";
  if (!s.starts_with(kPrefix)) return std::nullopt;
  auto res = omnibuf::base64_decode(s.substr(kPrefix.size()));
  if (!res) return std::nullopt;
  return std::move(res.value());
}

struct FieldAssignment {
  std::unordered_map<std::string, uint32_t> key_to_num;
  std::map<uint32_t, std::shared_ptr<FieldAssignment>> children;
  std::shared_ptr<omnibuf::SchemaMeta> meta;
};

inline void collect_child_objects(const JsonValue& val, std::vector<const JsonObject*>& dst) {
  if (const auto* obj = std::get_if<JsonObject>(&val.v)) {
    dst.push_back(obj);
  } else if (const auto* arr = std::get_if<JsonArray>(&val.v)) {
    for (const auto& elem : *arr) {
      collect_child_objects(elem, dst);
    }
  }
}

[[nodiscard]] inline uint32_t next_available_field_num(std::unordered_map<uint32_t, bool>& used,
                                                       uint32_t start) {
  uint32_t n = start;
  while (true) {
    if (n == 0) n = 1;
    if (n >= 19000u && n <= 19999u) n = 20000u;
    if (!used[n]) {
      used[n] = true;
      return n;
    }
    ++n;
  }
}

[[nodiscard]] inline std::shared_ptr<FieldAssignment> build_field_assignment(
    const std::vector<const JsonObject*>& objs,
    int schema_depth) {
  std::vector<std::string> keys;
  std::unordered_map<std::string, bool> seen;
  for (const JsonObject* obj : objs) {
    if (obj == nullptr) continue;
    for (const auto& [k, _] : obj->fields) {
      if (!seen[k]) {
        seen[k] = true;
        keys.push_back(k);
      }
    }
  }

  std::unordered_map<uint32_t, bool> used;
  auto assign = std::make_shared<FieldAssignment>();
  assign->meta = std::make_shared<omnibuf::SchemaMeta>();

  // Pass 1: reserve explicit field_<N> keys.
  for (const auto& k : keys) {
    if (auto fnum = parse_explicit_field_name(k, true)) {
      if (!used[*fnum]) {
        used[*fnum] = true;
        assign->key_to_num[k] = *fnum;
      }
    }
  }

  // Pass 2: assign sequential field numbers to named keys.
  uint32_t next_num = 1;
  for (const auto& k : keys) {
    if (assign->key_to_num.contains(k)) continue;
    const uint32_t fnum = next_available_field_num(used, next_num);
    next_num = fnum + 1;
    assign->key_to_num[k] = fnum;
    assign->meta->fields[fnum] = k;
  }

  for (const auto& k : keys) {
    const uint32_t fnum = assign->key_to_num[k];
    std::vector<const JsonObject*> child_objs;
    for (const JsonObject* obj : objs) {
      if (obj == nullptr) continue;
      for (const auto& [fk, fv] : obj->fields) {
        if (fk == k) {
          collect_child_objects(fv, child_objs);
        }
      }
    }
    if (!child_objs.empty()) {
      auto child_assign = build_field_assignment(child_objs, schema_depth + 2);
      assign->children[fnum] = child_assign;
      if (schema_depth + 3 <= omnibuf::MAX_CONTAINER_DEPTH && child_assign->meta &&
          (!child_assign->meta->fields.empty() || !child_assign->meta->children.empty())) {
        assign->meta->children[fnum] = child_assign->meta;
      }
    }
  }

  return assign;
}

[[nodiscard]] inline int infer_nested_array_hint(const std::vector<const JsonArray*>& inner_arrays) {
  bool has_elem = false;
  bool all_num = true;
  bool all_uint = true;
  bool all_int = true;
  bool all_str = true;
  bool all_b64 = true;
  bool all_bool = true;
  bool all_obj = true;
  bool all_arr = true;

  for (const JsonArray* arr : inner_arrays) {
    for (const auto& e : *arr) {
      if (std::holds_alternative<JsonNull>(e.v)) continue;
      has_elem = true;
      if (const auto* num = std::get_if<JsonNumber>(&e.v)) {
        all_str = all_bool = all_obj = all_arr = false;
        auto cls = classify_number(num->raw);
        if (!cls) {
          all_num = false;
          continue;
        }
        if (cls.value().kind == omnibuf::WireUint) {
          if (cls.value().u64 > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            all_int = false;
          }
        } else if (cls.value().kind == omnibuf::WireSint) {
          all_uint = false;
        } else {
          all_uint = false;
          all_int = false;
        }
      } else if (const auto* s = std::get_if<std::string>(&e.v)) {
        all_num = all_bool = all_obj = all_arr = false;
        if (all_b64 && !decode_base64_literal(*s).has_value()) {
          all_b64 = false;
        }
      } else if (std::holds_alternative<bool>(e.v)) {
        all_num = all_str = all_obj = all_arr = false;
      } else if (std::holds_alternative<JsonObject>(e.v)) {
        all_num = all_str = all_bool = all_arr = false;
      } else if (std::holds_alternative<JsonArray>(e.v)) {
        all_num = all_str = all_bool = all_obj = false;
      } else {
        return -1;
      }
    }
  }
  if (!has_elem) return -1;
  if (all_num) {
    if (all_uint) return static_cast<int>(omnibuf::WireUint);
    if (all_int) return static_cast<int>(omnibuf::WireSint);
    return static_cast<int>(omnibuf::WireFloat64);
  }
  if (all_str) {
    return static_cast<int>(all_b64 ? omnibuf::WireBytes : omnibuf::WireString);
  }
  if (all_bool) return static_cast<int>(omnibuf::WireBoolFalse);
  if (all_obj) return static_cast<int>(omnibuf::WireSubMsg);
  if (all_arr) return static_cast<int>(omnibuf::WireArray);
  return -1;
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> encode_object(
    const JsonObject& obj,
    const std::shared_ptr<FieldAssignment>& assign,
    int depth);

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> encode_array_body(
    const JsonArray& raw_elems,
    const std::shared_ptr<FieldAssignment>& shared_assign,
    int depth,
    int hint_wt) {
  if (depth > omnibuf::MAX_CONTAINER_DEPTH) {
    return omnibuf::Error{"omnibuf_from_json: array nesting depth exceeds max_depth"};
  }
  std::vector<const JsonValue*> elems;
  elems.reserve(raw_elems.size());
  for (const auto& e : raw_elems) {
    if (!std::holds_alternative<JsonNull>(e.v)) {
      elems.push_back(&e);
    }
  }
  std::vector<uint8_t> body;
  if (elems.empty()) {
    uint8_t elem_wt = omnibuf::WireUint;
    if (hint_wt >= 0) {
      elem_wt = static_cast<uint8_t>(hint_wt);
    } else if (shared_assign != nullptr) {
      elem_wt = omnibuf::WireSubMsg;
    }
    body.push_back(elem_wt);
    omnibuf::append_varint(body, 0);
    return body;
  }

  const auto& first = elems[0]->v;
  if (std::holds_alternative<bool>(first)) {
    body.push_back(omnibuf::WireBoolFalse);
    omnibuf::append_varint(body, elems.size());
    for (const JsonValue* e : elems) {
      const auto* b = std::get_if<bool>(&e->v);
      if (b == nullptr) return omnibuf::Error{"omnibuf_from_json: mixed types in boolean array"};
      body.push_back(*b ? uint8_t{1} : uint8_t{0});
    }
    return body;
  }

  if (std::holds_alternative<std::string>(first)) {
    bool all_b64 = (hint_wt != static_cast<int>(omnibuf::WireString));
    std::vector<std::vector<uint8_t>> decoded_bytes;
    if (all_b64) decoded_bytes.reserve(elems.size());
    for (const JsonValue* e : elems) {
      const auto* s = std::get_if<std::string>(&e->v);
      if (s == nullptr) return omnibuf::Error{"omnibuf_from_json: mixed types in string array"};
      if (all_b64) {
        if (auto b = decode_base64_literal(*s)) {
          decoded_bytes.push_back(std::move(*b));
        } else {
          all_b64 = false;
        }
      }
    }
    if (all_b64) {
      body.push_back(omnibuf::WireBytes);
      omnibuf::append_varint(body, decoded_bytes.size());
      for (const auto& b : decoded_bytes) {
        omnibuf::append_varint(body, b.size());
        body.insert(body.end(), b.begin(), b.end());
      }
    } else {
      body.push_back(omnibuf::WireString);
      omnibuf::append_varint(body, elems.size());
      for (const JsonValue* e : elems) {
        const auto& s = std::get<std::string>(e->v);
        omnibuf::append_varint(body, s.size());
        body.insert(body.end(), s.begin(), s.end());
      }
    }
    return body;
  }

  if (std::holds_alternative<JsonNumber>(first)) {
    bool all_uint = (hint_wt != static_cast<int>(omnibuf::WireSint) &&
                     hint_wt != static_cast<int>(omnibuf::WireFloat64));
    bool all_int = (hint_wt != static_cast<int>(omnibuf::WireFloat64));
    std::vector<uint64_t> u_vals(elems.size());
    std::vector<int64_t> i_vals(elems.size());
    std::vector<double> f_vals(elems.size());
    for (size_t i = 0; i < elems.size(); ++i) {
      const auto* num = std::get_if<JsonNumber>(&elems[i]->v);
      if (num == nullptr) return omnibuf::Error{"omnibuf_from_json: mixed types in numeric array"};
      auto cls = classify_number(num->raw);
      if (!cls) return omnibuf::Error{cls.error()};
      if (cls.value().kind == omnibuf::WireUint) {
        u_vals[i] = cls.value().u64;
        if (cls.value().u64 <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
          i_vals[i] = static_cast<int64_t>(cls.value().u64);
        } else {
          all_int = false;
        }
        f_vals[i] = static_cast<double>(cls.value().u64);
      } else if (cls.value().kind == omnibuf::WireSint) {
        all_uint = false;
        i_vals[i] = cls.value().i64;
        f_vals[i] = static_cast<double>(cls.value().i64);
      } else {
        all_uint = false;
        all_int = false;
        f_vals[i] = cls.value().f64;
      }
    }
    if (all_uint) {
      body.push_back(omnibuf::WireUint);
      omnibuf::append_varint(body, u_vals.size());
      for (uint64_t u : u_vals) omnibuf::append_varint(body, u);
    } else if (all_int) {
      body.push_back(omnibuf::WireSint);
      omnibuf::append_varint(body, i_vals.size());
      for (int64_t iv : i_vals) omnibuf::append_varint(body, omnibuf::encode_zigzag(iv));
    } else {
      body.push_back(omnibuf::WireFloat64);
      omnibuf::append_varint(body, f_vals.size());
      for (double fv : f_vals) omnibuf::append_u64_le(body, omnibuf::float64_to_bits(fv));
    }
    return body;
  }

  if (std::holds_alternative<JsonObject>(first)) {
    std::vector<const JsonObject*> objs;
    objs.reserve(elems.size());
    for (const JsonValue* e : elems) {
      const auto* o = std::get_if<JsonObject>(&e->v);
      if (o == nullptr) return omnibuf::Error{"omnibuf_from_json: mixed types in object array"};
      objs.push_back(o);
    }
    auto assign = shared_assign ? shared_assign : build_field_assignment(objs, 1);
    body.push_back(omnibuf::WireSubMsg);
    omnibuf::append_varint(body, objs.size());
    for (const JsonObject* o : objs) {
      auto sub = encode_object(*o, assign, depth + 1);
      if (!sub) return sub;
      omnibuf::append_varint(body, sub.value().size());
      body.insert(body.end(), sub.value().begin(), sub.value().end());
    }
    return body;
  }

  if (std::holds_alternative<JsonArray>(first)) {
    std::vector<const JsonArray*> inner_arrays;
    inner_arrays.reserve(elems.size());
    for (const JsonValue* e : elems) {
      const auto* a = std::get_if<JsonArray>(&e->v);
      if (a == nullptr) return omnibuf::Error{"omnibuf_from_json: mixed types in nested array"};
      inner_arrays.push_back(a);
    }
    const int inner_hint = infer_nested_array_hint(inner_arrays);
    body.push_back(omnibuf::WireArray);
    omnibuf::append_varint(body, inner_arrays.size());
    for (const JsonArray* inner : inner_arrays) {
      auto sub = encode_array_body(*inner, shared_assign, depth + 1, inner_hint);
      if (!sub) return sub;
      omnibuf::append_varint(body, sub.value().size());
      body.insert(body.end(), sub.value().begin(), sub.value().end());
    }
    return body;
  }

  return omnibuf::Error{"omnibuf_from_json: unsupported array element type"};
}

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> encode_object(
    const JsonObject& obj,
    const std::shared_ptr<FieldAssignment>& assign,
    int depth) {
  if (depth > omnibuf::MAX_CONTAINER_DEPTH) {
    return omnibuf::Error{"omnibuf_from_json: nesting depth exceeds max_depth"};
  }
  std::vector<uint8_t> dst;
  for (const auto& [key, val] : obj.fields) {
    if (std::holds_alternative<JsonNull>(val.v)) continue;
    const uint32_t fnum = assign->key_to_num.at(key);
    std::shared_ptr<FieldAssignment> child_assign;
    if (auto it = assign->children.find(fnum); it != assign->children.end()) {
      child_assign = it->second;
    }

    if (const auto* b = std::get_if<bool>(&val.v)) {
      omnibuf::append_tag(dst, fnum, *b ? omnibuf::WireBoolTrue : omnibuf::WireBoolFalse);
    } else if (const auto* num = std::get_if<JsonNumber>(&val.v)) {
      auto cls = classify_number(num->raw);
      if (!cls) return omnibuf::Error{cls.error()};
      if (cls.value().kind == omnibuf::WireUint) {
        omnibuf::append_tag(dst, fnum, omnibuf::WireUint);
        omnibuf::append_varint(dst, cls.value().u64);
      } else if (cls.value().kind == omnibuf::WireSint) {
        omnibuf::append_tag(dst, fnum, omnibuf::WireSint);
        omnibuf::append_varint(dst, omnibuf::encode_zigzag(cls.value().i64));
      } else {
        omnibuf::append_tag(dst, fnum, omnibuf::WireFloat64);
        omnibuf::append_u64_le(dst, omnibuf::float64_to_bits(cls.value().f64));
      }
    } else if (const auto* s = std::get_if<std::string>(&val.v)) {
      if (auto raw = decode_base64_literal(*s)) {
        omnibuf::append_tag(dst, fnum, omnibuf::WireBytes);
        omnibuf::append_varint(dst, raw->size());
        dst.insert(dst.end(), raw->begin(), raw->end());
      } else {
        omnibuf::append_tag(dst, fnum, omnibuf::WireString);
        omnibuf::append_varint(dst, s->size());
        dst.insert(dst.end(), s->begin(), s->end());
      }
    } else if (const auto* sub_obj = std::get_if<JsonObject>(&val.v)) {
      auto sub = encode_object(*sub_obj, child_assign, depth + 1);
      if (!sub) return sub;
      omnibuf::append_tag(dst, fnum, omnibuf::WireSubMsg);
      omnibuf::append_varint(dst, sub.value().size());
      dst.insert(dst.end(), sub.value().begin(), sub.value().end());
    } else if (const auto* arr = std::get_if<JsonArray>(&val.v)) {
      auto arr_body = encode_array_body(*arr, child_assign, depth + 1, -1);
      if (!arr_body) return arr_body;
      omnibuf::append_tag(dst, fnum, omnibuf::WireArray);
      omnibuf::append_varint(dst, arr_body.value().size());
      dst.insert(dst.end(), arr_body.value().begin(), arr_body.value().end());
    }
  }
  return dst;
}

}  // namespace json_codec

[[nodiscard]] inline omnibuf::Result<std::vector<uint8_t>> encode_json_to_omnibuf(
    std::string_view json_text,
    bool self_describing = true) {
  json_codec::Parser parser(json_text);
  auto root_res = parser.parse();
  if (!root_res) return omnibuf::Error{root_res.error()};
  const auto* root_obj = std::get_if<json_codec::JsonObject>(&root_res.value().v);
  if (root_obj == nullptr) {
    return omnibuf::Error{"omnibuf_from_json: top-level JSON value must be a JSON object"};
  }

  auto assign = json_codec::build_field_assignment({root_obj}, 1);
  auto body_res = json_codec::encode_object(*root_obj, assign, 0);
  if (!body_res) return body_res;

  if (self_describing && assign->meta &&
      (!assign->meta->fields.empty() || !assign->meta->children.empty())) {
    std::vector<uint8_t> out;
    out.reserve(body_res.value().size() + 64);
    auto f0_res = omnibuf::try_append_field0_schema_meta(out, *assign->meta);
    if (!f0_res) return omnibuf::Error{f0_res.error()};
    out.insert(out.end(), body_res.value().begin(), body_res.value().end());
    return out;
  }
  return body_res;
}

// ============================================================================
// omnibuf_each row materializer (messages, arrays, maps)
// ============================================================================

struct EachValue {
  enum class Kind { Null, Int64, Double, Text, Blob };
  Kind kind = Kind::Null;
  int64_t i64 = 0;
  double f64 = 0.0;
  std::string text;
  std::vector<uint8_t> blob;

  static EachValue make_null() { return {}; }
  static EachValue make_int(int64_t v) {
    EachValue e;
    e.kind = Kind::Int64;
    e.i64 = v;
    return e;
  }
  static EachValue make_uint(uint64_t v) {
    if (v <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return make_int(static_cast<int64_t>(v));
    }
    return make_text(omnibuf::detail::int_to_dec(v));
  }
  static EachValue make_double(double v) {
    EachValue e;
    e.kind = Kind::Double;
    e.f64 = v;
    return e;
  }
  static EachValue make_text(std::string v) {
    EachValue e;
    e.kind = Kind::Text;
    e.text = std::move(v);
    return e;
  }
  static EachValue make_blob(std::vector<uint8_t> v) {
    EachValue e;
    e.kind = Kind::Blob;
    e.blob = std::move(v);
    return e;
  }
};

struct EachRow {
  std::optional<int64_t> field_num;
  std::optional<std::string> name;
  std::string wire_type;
  EachValue value;
  std::vector<uint8_t> raw_bytes;
};

namespace each_detail {

[[nodiscard]] inline std::string blind_value_to_json_lossy(const omnibuf::BlindValue& val) {
  std::string out;
  out.reserve(64);
  bool has_non_finite = false;
  bool depth_exceeded = false;
  omnibuf::detail::append_blind_value_json(out, val, has_non_finite, depth_exceeded, 0);
  return out;
}

struct ElemDecodeResult {
  EachValue value;
  std::vector<uint8_t> raw_bytes;
  size_t next_pos = 0;
};

[[nodiscard]] inline omnibuf::Result<ElemDecodeResult> decode_container_elem(
    std::span<const uint8_t> body,
    size_t p,
    uint8_t wt,
    const std::shared_ptr<const omnibuf::detail::BlindSchema>& child_schema,
    int depth,
    omnibuf::DecodeState& state) {
  switch (wt) {
    case omnibuf::WireUint: {
      const auto [v, vn] = omnibuf::decode_varint(body.subspan(p));
      if (vn == 0) return omnibuf::Error{"omnibuf: truncated WireUint in container"};
      return ElemDecodeResult{EachValue::make_uint(v),
                              std::vector<uint8_t>(body.data() + p, body.data() + p + vn), p + vn};
    }
    case omnibuf::WireSint: {
      const auto [v, vn] = omnibuf::decode_varint(body.subspan(p));
      if (vn == 0) return omnibuf::Error{"omnibuf: truncated WireSint in container"};
      return ElemDecodeResult{EachValue::make_int(omnibuf::decode_zigzag(v)),
                              std::vector<uint8_t>(body.data() + p, body.data() + p + vn), p + vn};
    }
    case omnibuf::WireBoolFalse: {
      if (p >= body.size() || body[p] > 1u) {
        return omnibuf::Error{"omnibuf: invalid bool byte in container"};
      }
      return ElemDecodeResult{EachValue::make_int(body[p] == 1u ? 1 : 0),
                              std::vector<uint8_t>{body[p]}, p + 1};
    }
    case omnibuf::WireFixed32:
    case omnibuf::WireSfixed32:
    case omnibuf::WireFloat32: {
      if (body.size() - p < 4) return omnibuf::Error{"omnibuf: truncated 32-bit container value"};
      const uint32_t bits = omnibuf::read_u32_le(body.data() + p);
      std::vector<uint8_t> raw(body.data() + p, body.data() + p + 4);
      if (wt == omnibuf::WireFloat32) {
        return ElemDecodeResult{EachValue::make_double(static_cast<double>(omnibuf::bits_to_float32(bits))),
                                std::move(raw), p + 4};
      }
      if (wt == omnibuf::WireSfixed32) {
        return ElemDecodeResult{EachValue::make_int(static_cast<int64_t>(static_cast<int32_t>(bits))),
                                std::move(raw), p + 4};
      }
      return ElemDecodeResult{EachValue::make_uint(bits), std::move(raw), p + 4};
    }
    case omnibuf::WireFixed64:
    case omnibuf::WireSfixed64:
    case omnibuf::WireFloat64: {
      if (body.size() - p < 8) return omnibuf::Error{"omnibuf: truncated 64-bit container value"};
      const uint64_t bits = omnibuf::read_u64_le(body.data() + p);
      std::vector<uint8_t> raw(body.data() + p, body.data() + p + 8);
      if (wt == omnibuf::WireFloat64) {
        return ElemDecodeResult{EachValue::make_double(omnibuf::bits_to_float64(bits)),
                                std::move(raw), p + 8};
      }
      if (wt == omnibuf::WireSfixed64) {
        return ElemDecodeResult{EachValue::make_int(static_cast<int64_t>(bits)), std::move(raw),
                                p + 8};
      }
      return ElemDecodeResult{EachValue::make_uint(bits), std::move(raw), p + 8};
    }
    case omnibuf::WireString: {
      auto sr = omnibuf::read_str_slice(body, p);
      if (!sr) return omnibuf::Error{sr.error()};
      const auto sp = sr.value().slice;
      return ElemDecodeResult{
          EachValue::make_text(std::string(reinterpret_cast<const char*>(sp.data()), sp.size())),
          std::vector<uint8_t>(sp.begin(), sp.end()), sr.value().next_pos};
    }
    case omnibuf::WireBytes: {
      auto br = omnibuf::read_len_slice(body, p, 0);
      if (!br) return omnibuf::Error{br.error()};
      const auto sp = br.value().slice;
      std::vector<uint8_t> raw(sp.begin(), sp.end());
      return ElemDecodeResult{EachValue::make_blob(raw), std::move(raw), br.value().next_pos};
    }
    case omnibuf::WireSubMsg: {
      auto sub = omnibuf::read_len_slice(body, p, 0);
      if (!sub) return omnibuf::Error{sub.error()};
      const auto sp = sub.value().slice;
      auto obj = omnibuf::detail::decode_blind_with_schema(sp, child_schema, depth + 1, state);
      if (!obj) return omnibuf::Error{obj.error()};
      return ElemDecodeResult{EachValue::make_text(blind_value_to_json_lossy(omnibuf::BlindValue(std::move(obj.value())))),
                              std::vector<uint8_t>(sp.begin(), sp.end()), sub.value().next_pos};
    }
    case omnibuf::WireArray: {
      auto arr_sl = omnibuf::read_len_slice(body, p, 2);
      if (!arr_sl) return omnibuf::Error{arr_sl.error()};
      const auto sp = arr_sl.value().slice;
      omnibuf::BlindArray arr;
      auto ar = omnibuf::detail::decode_array_body_blind(arr, sp, child_schema, depth + 1, state);
      if (!ar) return omnibuf::Error{ar.error()};
      return ElemDecodeResult{EachValue::make_text(blind_value_to_json_lossy(omnibuf::BlindValue(std::move(arr)))),
                              std::vector<uint8_t>(sp.begin(), sp.end()), arr_sl.value().next_pos};
    }
    case omnibuf::WireMap: {
      auto map_sl = omnibuf::read_len_slice(body, p, 3);
      if (!map_sl) return omnibuf::Error{map_sl.error()};
      const auto sp = map_sl.value().slice;
      omnibuf::BlindObject mp;
      auto mr = omnibuf::detail::decode_map_body_blind(mp, sp, child_schema, depth + 1, state);
      if (!mr) return omnibuf::Error{mr.error()};
      return ElemDecodeResult{EachValue::make_text(blind_value_to_json_lossy(omnibuf::BlindValue(std::move(mp)))),
                              std::vector<uint8_t>(sp.begin(), sp.end()), map_sl.value().next_pos};
    }
    case omnibuf::WireExtended: {
      auto ext_sl = omnibuf::read_len_slice(body, p, 1);
      if (!ext_sl) return omnibuf::Error{ext_sl.error()};
      const auto sp = ext_sl.value().slice;
      std::vector<uint8_t> raw(sp.begin(), sp.end());
      return ElemDecodeResult{EachValue::make_blob(raw), std::move(raw), ext_sl.value().next_pos};
    }
    default:
      return omnibuf::Error{"omnibuf: unsupported container value wire type"};
  }
}

[[nodiscard]] inline omnibuf::Result<std::vector<EachRow>> materialize_array_bodies(
    const std::vector<std::span<const uint8_t>>& bodies,
    const std::shared_ptr<const omnibuf::detail::BlindSchema>& child_schema,
    int depth,
    omnibuf::DecodeState& state) {
  std::vector<EachRow> rows;
  int64_t idx = 0;
  for (const auto body : bodies) {
    const auto hdr = omnibuf::parse_array_header(body);
    if (!hdr.ok) return omnibuf::Error{"omnibuf: invalid WireArray header"};
    if (!state.charge_elements(hdr.count)) {
      return omnibuf::Error{"omnibuf: WireArray exceeds max_total_elements"};
    }
    const char* wt_str = wire_type_name(hdr.elem_wt);
    if (wt_str == nullptr) return omnibuf::Error{"omnibuf: unsupported WireArray element type"};
    size_t p = hdr.pos;
    for (size_t i = 0; i < hdr.count; ++i) {
      auto elem = decode_container_elem(body, p, hdr.elem_wt, child_schema, depth, state);
      if (!elem) return omnibuf::Error{elem.error()};
      rows.push_back(EachRow{idx++, std::nullopt, wt_str, std::move(elem.value().value),
                             std::move(elem.value().raw_bytes)});
      p = elem.value().next_pos;
    }
    if (p != body.size()) return omnibuf::Error{"omnibuf: WireArray trailing bytes"};
  }
  return rows;
}

[[nodiscard]] inline omnibuf::Result<std::vector<EachRow>> materialize_map_bodies(
    const std::vector<std::span<const uint8_t>>& bodies,
    const std::shared_ptr<const omnibuf::detail::BlindSchema>& child_schema,
    int depth,
    omnibuf::DecodeState& state) {
  struct MapRowData {
    std::string wire_type;
    EachValue value;
    std::vector<uint8_t> raw_bytes;
  };
  std::map<std::string, MapRowData> entries;
  for (const auto body : bodies) {
    const auto hdr = omnibuf::parse_map_header(body);
    if (!hdr.ok) return omnibuf::Error{"omnibuf: invalid WireMap header"};
    if (!state.charge_elements(hdr.count)) {
      return omnibuf::Error{"omnibuf: WireMap exceeds max_total_elements"};
    }
    const char* val_wt_str = wire_type_name(hdr.val_wt);
    if (val_wt_str == nullptr) return omnibuf::Error{"omnibuf: unsupported WireMap value type"};
    size_t p = hdr.pos;
    for (size_t i = 0; i < hdr.count; ++i) {
      auto k_res = omnibuf::detail::decode_map_key_blind(body, p, hdr.key_wt);
      if (!k_res) return omnibuf::Error{k_res.error()};
      auto v_res =
          decode_container_elem(body, k_res.value().next_pos, hdr.val_wt, child_schema, depth, state);
      if (!v_res) return omnibuf::Error{v_res.error()};
      entries[std::move(k_res.value().key)] =
          MapRowData{val_wt_str, std::move(v_res.value().value), std::move(v_res.value().raw_bytes)};
      p = v_res.value().next_pos;
    }
    if (p != body.size()) return omnibuf::Error{"omnibuf: WireMap trailing bytes"};
  }

  std::vector<EachRow> rows;
  rows.reserve(entries.size());
  for (auto& [k, entry] : entries) {
    rows.push_back(EachRow{std::nullopt, std::move(k), std::move(entry.wire_type),
                           std::move(entry.value), std::move(entry.raw_bytes)});
  }
  return rows;
}

[[nodiscard]] inline omnibuf::Result<std::vector<EachRow>> materialize_message(
    std::span<const uint8_t> msg,
    const std::shared_ptr<const omnibuf::detail::BlindSchema>& inherited,
    int depth,
    omnibuf::DecodeState& state) {
  auto local_res = detail::scan_local_field0(msg, depth, state);
  if (!local_res) return omnibuf::Error{local_res.error()};
  std::shared_ptr<const omnibuf::detail::BlindSchema> active_schema = inherited;
  if (local_res.value()) {
    auto node = std::make_shared<omnibuf::detail::BlindSchema>();
    node->local = std::move(local_res.value());
    node->parent = inherited;
    active_schema = std::move(node);
  }

  struct FieldEntry {
    uint8_t wt = 0;
    EachValue value;
    std::vector<uint8_t> raw_bytes;
    std::vector<std::span<const uint8_t>> container_bodies;
    bool is_submsg = false;
    bool is_array = false;
    bool is_map = false;
  };

  std::map<uint32_t, FieldEntry> fields;
  size_t pos = 0;
  const size_t n = msg.size();

  while (pos < n) {
    const auto [tag, tn] = omnibuf::decode_varint(msg.subspan(pos));
    if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
      return omnibuf::Error{"omnibuf: corrupt or truncated tag"};
    }
    pos += tn;
    const uint32_t fnum = static_cast<uint32_t>(tag >> 4);
    const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
    if (fnum == 0) {
      auto f0 = omnibuf::read_len_slice(msg, pos, 0);
      if (!f0) return omnibuf::Error{f0.error()};
      pos = f0.value().next_pos;
      continue;
    }

    auto& entry = fields[fnum];
    entry.wt = wt;
    switch (wt) {
      case omnibuf::WireUint: {
        const auto [v, vn] = omnibuf::decode_varint(msg.subspan(pos));
        if (vn == 0) return omnibuf::Error{"omnibuf: truncated WireUint"};
        entry.value = EachValue::make_uint(v);
        entry.raw_bytes.assign(msg.data() + pos, msg.data() + pos + vn);
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos += vn;
        break;
      }
      case omnibuf::WireSint: {
        const auto [v, vn] = omnibuf::decode_varint(msg.subspan(pos));
        if (vn == 0) return omnibuf::Error{"omnibuf: truncated WireSint"};
        entry.value = EachValue::make_int(omnibuf::decode_zigzag(v));
        entry.raw_bytes.assign(msg.data() + pos, msg.data() + pos + vn);
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos += vn;
        break;
      }
      case omnibuf::WireBoolFalse:
      case omnibuf::WireBoolTrue: {
        entry.value = EachValue::make_int(wt == omnibuf::WireBoolTrue ? 1 : 0);
        entry.raw_bytes.clear();
        entry.is_submsg = entry.is_array = entry.is_map = false;
        break;
      }
      case omnibuf::WireFixed32:
      case omnibuf::WireSfixed32:
      case omnibuf::WireFloat32: {
        if (n - pos < 4) return omnibuf::Error{"omnibuf: truncated 32-bit field"};
        const uint32_t bits = omnibuf::read_u32_le(msg.data() + pos);
        entry.raw_bytes.assign(msg.data() + pos, msg.data() + pos + 4);
        if (wt == omnibuf::WireFloat32) {
          entry.value = EachValue::make_double(static_cast<double>(omnibuf::bits_to_float32(bits)));
        } else if (wt == omnibuf::WireSfixed32) {
          entry.value = EachValue::make_int(static_cast<int64_t>(static_cast<int32_t>(bits)));
        } else {
          entry.value = EachValue::make_uint(bits);
        }
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos += 4;
        break;
      }
      case omnibuf::WireFixed64:
      case omnibuf::WireSfixed64:
      case omnibuf::WireFloat64: {
        if (n - pos < 8) return omnibuf::Error{"omnibuf: truncated 64-bit field"};
        const uint64_t bits = omnibuf::read_u64_le(msg.data() + pos);
        entry.raw_bytes.assign(msg.data() + pos, msg.data() + pos + 8);
        if (wt == omnibuf::WireFloat64) {
          entry.value = EachValue::make_double(omnibuf::bits_to_float64(bits));
        } else if (wt == omnibuf::WireSfixed64) {
          entry.value = EachValue::make_int(static_cast<int64_t>(bits));
        } else {
          entry.value = EachValue::make_uint(bits);
        }
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos += 8;
        break;
      }
      case omnibuf::WireString: {
        auto sr = omnibuf::read_str_slice(msg, pos);
        if (!sr) return omnibuf::Error{sr.error()};
        const auto sp = sr.value().slice;
        entry.value =
            EachValue::make_text(std::string(reinterpret_cast<const char*>(sp.data()), sp.size()));
        entry.raw_bytes.assign(sp.begin(), sp.end());
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos = sr.value().next_pos;
        break;
      }
      case omnibuf::WireBytes: {
        auto br = omnibuf::read_len_slice(msg, pos, 0);
        if (!br) return omnibuf::Error{br.error()};
        const auto sp = br.value().slice;
        entry.raw_bytes.assign(sp.begin(), sp.end());
        entry.value = EachValue::make_blob(entry.raw_bytes);
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos = br.value().next_pos;
        break;
      }
      case omnibuf::WireSubMsg: {
        auto sub = omnibuf::read_len_slice(msg, pos, 0);
        if (!sub) return omnibuf::Error{sub.error()};
        const auto sp = sub.value().slice;
        if (!entry.is_submsg) {
          entry.raw_bytes.assign(sp.begin(), sp.end());
          entry.is_submsg = true;
          entry.is_array = entry.is_map = false;
        } else {
          entry.raw_bytes.insert(entry.raw_bytes.end(), sp.begin(), sp.end());
        }
        pos = sub.value().next_pos;
        break;
      }
      case omnibuf::WireArray: {
        auto arr_sl = omnibuf::read_len_slice(msg, pos, 2);
        if (!arr_sl) return omnibuf::Error{arr_sl.error()};
        const auto sp = arr_sl.value().slice;
        if (!entry.is_array) {
          entry.container_bodies.clear();
          entry.is_array = true;
          entry.is_submsg = entry.is_map = false;
        }
        entry.container_bodies.push_back(sp);
        entry.raw_bytes.assign(sp.begin(), sp.end());
        pos = arr_sl.value().next_pos;
        break;
      }
      case omnibuf::WireMap: {
        auto map_sl = omnibuf::read_len_slice(msg, pos, 3);
        if (!map_sl) return omnibuf::Error{map_sl.error()};
        const auto sp = map_sl.value().slice;
        if (!entry.is_map) {
          entry.container_bodies.clear();
          entry.is_map = true;
          entry.is_submsg = entry.is_array = false;
        }
        entry.container_bodies.push_back(sp);
        entry.raw_bytes.assign(sp.begin(), sp.end());
        pos = map_sl.value().next_pos;
        break;
      }
      case omnibuf::WireExtended: {
        auto ext_sl = omnibuf::read_len_slice(msg, pos, 1);
        if (!ext_sl) return omnibuf::Error{ext_sl.error()};
        const auto sp = ext_sl.value().slice;
        entry.raw_bytes.assign(sp.begin(), sp.end());
        entry.value = EachValue::make_blob(entry.raw_bytes);
        entry.is_submsg = entry.is_array = entry.is_map = false;
        pos = ext_sl.value().next_pos;
        break;
      }
      default:
        return omnibuf::Error{"omnibuf: unsupported wire type"};
    }
  }

  std::vector<EachRow> rows;
  rows.reserve(fields.size());
  for (auto& [fnum, entry] : fields) {
    std::string fname = active_schema ? active_schema->field_name(fnum) : std::string{};
    if (fname.empty()) {
      fname = "field_" + omnibuf::detail::int_to_dec(fnum);
    }
    const auto child_schema = omnibuf::detail::BlindSchema::child_of(active_schema, fnum);
    if (entry.is_submsg) {
      auto sub_obj =
          omnibuf::detail::decode_blind_with_schema(entry.raw_bytes, child_schema, depth + 1, state);
      if (!sub_obj) return omnibuf::Error{sub_obj.error()};
      entry.value = EachValue::make_text(
          blind_value_to_json_lossy(omnibuf::BlindValue(std::move(sub_obj.value()))));
    } else if (entry.is_array) {
      omnibuf::BlindArray arr;
      for (const auto body : entry.container_bodies) {
        auto ar = omnibuf::detail::decode_array_body_blind(arr, body, child_schema, depth + 1, state);
        if (!ar) return omnibuf::Error{ar.error()};
      }
      entry.value =
          EachValue::make_text(blind_value_to_json_lossy(omnibuf::BlindValue(std::move(arr))));
    } else if (entry.is_map) {
      omnibuf::BlindObject mp;
      for (const auto body : entry.container_bodies) {
        auto mr = omnibuf::detail::decode_map_body_blind(mp, body, child_schema, depth + 1, state);
        if (!mr) return omnibuf::Error{mr.error()};
      }
      entry.value =
          EachValue::make_text(blind_value_to_json_lossy(omnibuf::BlindValue(std::move(mp))));
    }
    const char* wt_str = wire_type_name(entry.wt);
    rows.push_back(EachRow{static_cast<int64_t>(fnum), std::move(fname),
                           wt_str ? wt_str : "unknown", std::move(entry.value),
                           std::move(entry.raw_bytes)});
  }
  return rows;
}

}  // namespace each_detail

[[nodiscard]] inline omnibuf::Result<std::vector<EachRow>> materialize_each(
    std::span<const uint8_t> packet,
    std::span<const PathStep> steps) {
  auto valid = omnibuf::validate_message_bytes(packet, 0);
  if (!valid) return omnibuf::Error{valid.error()};

  omnibuf::DecodeState state{};
  if (steps.empty()) {
    return each_detail::materialize_message(packet, nullptr, 0, state);
  }

  // Navigate with Field #0 propagation enabled at every level so child schemas survive numeric steps.
  std::span<const uint8_t> cur_msg = packet;
  std::vector<uint8_t> owned_buf;
  std::shared_ptr<const omnibuf::detail::BlindSchema> active_schema;

  for (size_t i = 0; i < steps.size(); ++i) {
    const int depth = static_cast<int>(i);
    auto local_res = detail::scan_local_field0(cur_msg, depth, state);
    if (!local_res) return omnibuf::Error{local_res.error()};
    if (local_res.value()) {
      auto node = std::make_shared<omnibuf::detail::BlindSchema>();
      node->local = std::move(local_res.value());
      node->parent = active_schema;
      active_schema = std::move(node);
    }

    uint32_t fnum = 0;
    if (steps[i].is_numeric) {
      fnum = steps[i].field_num;
    } else {
      fnum = detail::resolve_name_in_schema(active_schema, steps[i].name);
      if (fnum == 0) return std::vector<EachRow>{};
    }

    if (i + 1 < steps.size()) {
      auto hop = detail::hop_to_submsg(cur_msg, fnum);
      if (!hop.packet_valid) return omnibuf::Error{"omnibuf: corrupt packet"};
      if (!hop.found) return std::vector<EachRow>{};
      if (hop.is_merged) {
        owned_buf = std::move(hop.merged);
        cur_msg = owned_buf;
      } else {
        cur_msg = hop.single;
      }
      active_schema = omnibuf::detail::BlindSchema::child_of(active_schema, fnum);
      continue;
    }

    // Final target field: inspect its wire type and collect merged occurrences.
    const auto child_schema = omnibuf::detail::BlindSchema::child_of(active_schema, fnum);
    std::vector<uint8_t> merged_sub;
    std::vector<std::span<const uint8_t>> array_bodies;
    std::vector<std::span<const uint8_t>> map_bodies;
    uint8_t last_wt = 0;
    bool found = false;

    size_t pos = 0;
    const size_t n = cur_msg.size();
    while (pos < n) {
      const auto [tag, tn] = omnibuf::decode_varint(cur_msg.subspan(pos));
      if (tn == 0 || (tag >> 4) > omnibuf::MAX_FIELD_NUMBER) {
        return omnibuf::Error{"omnibuf: corrupt tag"};
      }
      pos += tn;
      const uint32_t cfnum = static_cast<uint32_t>(tag >> 4);
      const uint8_t wt = static_cast<uint8_t>(tag & 0x0Fu);
      if (cfnum == fnum) {
        found = true;
        last_wt = wt;
        if (wt == omnibuf::WireSubMsg) {
          auto sl = omnibuf::read_len_slice(cur_msg, pos, 0);
          if (!sl) return omnibuf::Error{sl.error()};
          merged_sub.insert(merged_sub.end(), sl.value().slice.begin(), sl.value().slice.end());
          pos = sl.value().next_pos;
          continue;
        }
        if (wt == omnibuf::WireArray) {
          auto sl = omnibuf::read_len_slice(cur_msg, pos, 2);
          if (!sl) return omnibuf::Error{sl.error()};
          array_bodies.push_back(sl.value().slice);
          pos = sl.value().next_pos;
          continue;
        }
        if (wt == omnibuf::WireMap) {
          auto sl = omnibuf::read_len_slice(cur_msg, pos, 3);
          if (!sl) return omnibuf::Error{sl.error()};
          map_bodies.push_back(sl.value().slice);
          pos = sl.value().next_pos;
          continue;
        }
      }
      const auto sk = omnibuf::fast_skip_value(cur_msg, pos, wt);
      if (!sk.ok) return omnibuf::Error{"omnibuf: corrupt field payload"};
      pos = sk.next_pos;
    }

    if (!found) return std::vector<EachRow>{};
    if (last_wt == omnibuf::WireSubMsg) {
      return each_detail::materialize_message(merged_sub, child_schema, depth + 1, state);
    }
    if (last_wt == omnibuf::WireArray) {
      return each_detail::materialize_array_bodies(array_bodies, child_schema, depth + 1, state);
    }
    if (last_wt == omnibuf::WireMap) {
      return each_detail::materialize_map_bodies(map_bodies, child_schema, depth + 1, state);
    }

    // Scalar leaf: return the single matching row from the parent message.
    auto all_rows = each_detail::materialize_message(cur_msg, active_schema, depth, state);
    if (!all_rows) return all_rows;
    std::vector<EachRow> single;
    for (auto& r : all_rows.value()) {
      if (r.field_num && *r.field_num == static_cast<int64_t>(fnum)) {
        single.push_back(std::move(r));
        break;
      }
    }
    return single;
  }

  return std::vector<EachRow>{};
}

}  // namespace omnibuf_sqlite
