#include <sqlite3ext.h>
SQLITE_EXTENSION_INIT1

#include <cstdint>
#include <cstring>
#include <exception>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "omnibuf_core.hpp"

#if defined(_WIN32)
#define OMNIBUF_SQLITE_EXPORT __declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
#define OMNIBUF_SQLITE_EXPORT __attribute__((visibility("default")))
#else
#define OMNIBUF_SQLITE_EXPORT
#endif

namespace {

using namespace omnibuf_sqlite;

[[nodiscard]] bool extract_blob_arg(sqlite3_context* ctx,
                                    sqlite3_value* val,
                                    std::span<const uint8_t>& out,
                                    bool& is_null) noexcept {
  const int t = sqlite3_value_type(val);
  if (t == SQLITE_NULL) {
    is_null = true;
    return true;
  }
  is_null = false;
  if (t != SQLITE_BLOB) {
    sqlite3_result_error(ctx, "omnibuf: payload must be a BLOB", -1);
    return false;
  }
  const int len = sqlite3_value_bytes(val);
  if (len <= 0) {
    out = {};
    return true;
  }
  const void* ptr = sqlite3_value_blob(val);
  out = std::span<const uint8_t>(static_cast<const uint8_t*>(ptr), static_cast<size_t>(len));
  return true;
}

[[nodiscard]] bool parse_path_args(sqlite3_context* ctx,
                                   int argc,
                                   sqlite3_value** argv,
                                   int first_path_idx,
                                   std::vector<PathStep>& steps,
                                   bool& has_null) {
  has_null = false;
  for (int i = first_path_idx; i < argc; ++i) {
    const int t = sqlite3_value_type(argv[i]);
    if (t == SQLITE_NULL) {
      has_null = true;
      return true;
    }
    if (t == SQLITE_INTEGER) {
      const sqlite3_int64 n = sqlite3_value_int64(argv[i]);
      if (n <= 0 || n > static_cast<sqlite3_int64>(omnibuf::MAX_FIELD_NUMBER)) {
        sqlite3_result_error(ctx, "omnibuf: field number out of range (1..536870911)", -1);
        return false;
      }
      steps.push_back(PathStep{static_cast<uint32_t>(n), {}, true});
      if (steps.size() > static_cast<size_t>(omnibuf::MAX_CONTAINER_DEPTH) + 1u) {
        sqlite3_result_error(ctx, "omnibuf: path depth exceeds max_depth", -1);
        return false;
      }
    } else if (t == SQLITE_TEXT) {
      const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(argv[i]));
      const int len = sqlite3_value_bytes(argv[i]);
      std::string_view sv(txt ? txt : "", len > 0 ? static_cast<size_t>(len) : 0u);
      auto res = append_path_string(sv, steps);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
        return false;
      }
    } else {
      sqlite3_result_error(ctx, "omnibuf: path argument must be TEXT or INTEGER", -1);
      return false;
    }
  }
  return true;
}

void result_blob_span(sqlite3_context* ctx, std::span<const uint8_t> buf) {
  if (buf.empty()) {
    sqlite3_result_blob(ctx, "", 0, SQLITE_STATIC);
  } else {
    sqlite3_result_blob64(ctx, buf.data(), static_cast<sqlite3_uint64>(buf.size()),
                          SQLITE_TRANSIENT);
  }
}

void result_blob(sqlite3_context* ctx, const std::vector<uint8_t>& buf) {
  result_blob_span(ctx, buf);
}

void delete_cached_path(void* p) noexcept {
  delete static_cast<CachedPath*>(p);
}

struct CachedExtSchemaAux {
  const CachedPath* owner_path = nullptr;
  uint32_t ids[kMaxPathDepth]{};
  uint8_t depth = 0;
  bool resolved_ok = false;
  bool is_empty_schema = false;
};

void delete_cached_ext_schema(void* p) noexcept {
  delete static_cast<CachedExtSchemaAux*>(p);
}

// Sentinel address used with sqlite3_set_auxdata on variadic path arguments 2..argc-1
// so we can detect whether every variadic argument is a query-constant expression.
int g_const_arg_sentinel = 0;

void result_text(sqlite3_context* ctx, std::string_view s) {
  if (s.empty()) {
    sqlite3_result_text(ctx, "", 0, SQLITE_STATIC);
  } else {
    sqlite3_result_text64(ctx, s.data(), static_cast<sqlite3_uint64>(s.size()), SQLITE_TRANSIENT,
                          SQLITE_UTF8);
  }
}

void result_each_value(sqlite3_context* ctx, const EachValue& v) {
  switch (v.kind) {
    case EachValue::Kind::Null:
      sqlite3_result_null(ctx);
      break;
    case EachValue::Kind::Int64:
      sqlite3_result_int64(ctx, v.i64);
      break;
    case EachValue::Kind::Double:
      sqlite3_result_double(ctx, v.f64);
      break;
    case EachValue::Kind::Text:
      result_text(ctx, v.text);
      break;
    case EachValue::Kind::Blob:
      result_blob(ctx, v.blob);
      break;
  }
}

// ============================================================================
// Core scalar SQL functions
// ============================================================================

void fn_omnibuf_valid(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 1) {
    sqlite3_result_error(ctx, "omnibuf_valid expects 1 argument", -1);
    return;
  }
  try {
    const int t = sqlite3_value_type(argv[0]);
    if (t == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    if (t != SQLITE_BLOB) {
      sqlite3_result_int(ctx, 0);
      return;
    }
    const int len = sqlite3_value_bytes(argv[0]);
    std::span<const uint8_t> data;
    if (len > 0) {
      data = std::span<const uint8_t>(static_cast<const uint8_t*>(sqlite3_value_blob(argv[0])),
                                      static_cast<size_t>(len));
    }
    auto ok = omnibuf::validate_message_bytes(data, 0);
    sqlite3_result_int(ctx, ok ? 1 : 0);
  } catch (...) {
    sqlite3_result_int(ctx, 0);
  }
}

void fn_omnibuf_to_json(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc < 1 || argc > 2) {
    sqlite3_result_error(ctx, "omnibuf_to_json expects 1 or 2 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    if (argc == 1 || sqlite3_value_type(argv[1]) == SQLITE_NULL) {
      auto res = omnibuf::decode_blind_json(data);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
        return;
      }
      result_text(ctx, res.value());
      return;
    }
    if (sqlite3_value_type(argv[1]) != SQLITE_BLOB) {
      sqlite3_result_error(ctx, "omnibuf: schema must be a BLOB", -1);
      return;
    }
    const void* sptr = sqlite3_value_blob(argv[1]);
    const int slen = sqlite3_value_bytes(argv[1]);
    std::span<const uint8_t> schema;
    if (slen > 0) {
      schema = std::span<const uint8_t>(static_cast<const uint8_t*>(sptr),
                                        static_cast<size_t>(slen));
    }
    auto res = decode_blind_json_with_schema(data, schema);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_text(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_to_json: internal error", -1);
  }
}

void fn_omnibuf_from_json(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc < 1 || argc > 2) {
    sqlite3_result_error(ctx, "omnibuf_from_json expects 1 or 2 arguments", -1);
    return;
  }
  try {
    const int t0 = sqlite3_value_type(argv[0]);
    if (t0 == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    if (t0 != SQLITE_TEXT) {
      sqlite3_result_error(ctx, "omnibuf_from_json: first argument must be JSON text", -1);
      return;
    }
    const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
    const int len = sqlite3_value_bytes(argv[0]);
    std::string_view sv(txt ? txt : "", len > 0 ? static_cast<size_t>(len) : 0u);

    bool self_describing = true;
    if (argc == 2 && sqlite3_value_type(argv[1]) != SQLITE_NULL) {
      self_describing = (sqlite3_value_int64(argv[1]) != 0);
    }

    auto res = encode_json_to_omnibuf(sv, self_describing);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_from_json: internal error", -1);
  }
}

void fn_omnibuf_schema(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 1) {
    sqlite3_result_error(ctx, "omnibuf_schema expects 1 argument", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    auto res = extract_schema_meta(data);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    if (!res.value().has_value()) {
      sqlite3_result_null(ctx);
      return;
    }
    result_text(ctx, schema_meta_to_json(*res.value()));
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_schema: internal error", -1);
  }
}

void fn_omnibuf_extract_schema(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 1) {
    sqlite3_result_error(ctx, "omnibuf_extract_schema expects 1 argument", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    auto res = extract_schema_bytes(data);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    if (!res.value().has_value()) {
      sqlite3_result_null(ctx);
      return;
    }
    result_blob(ctx, *res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_extract_schema: internal error", -1);
  }
}

void fn_omnibuf_strip_schema(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 1) {
    sqlite3_result_error(ctx, "omnibuf_strip_schema expects 1 argument", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    auto res = strip_schema_view(data);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob_span(ctx, res.value().span());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_strip_schema: internal error", -1);
  }
}

void fn_omnibuf_attach_schema(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 2) {
    sqlite3_result_error(ctx, "omnibuf_attach_schema expects 2 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    const int t1 = sqlite3_value_type(argv[1]);
    if (t1 == SQLITE_NULL) {
      auto ok = validate_message_framing(data);
      if (!ok) {
        sqlite3_result_error(ctx, ok.error().c_str(), -1);
        return;
      }
      result_blob_span(ctx, data);
      return;
    }
    if (t1 != SQLITE_BLOB) {
      sqlite3_result_error(ctx, "omnibuf: schema must be a BLOB", -1);
      return;
    }
    const void* sptr = sqlite3_value_blob(argv[1]);
    const int slen = sqlite3_value_bytes(argv[1]);
    if (slen <= 0) {
      auto ok = validate_message_framing(data);
      if (!ok) {
        sqlite3_result_error(ctx, ok.error().c_str(), -1);
        return;
      }
      result_blob_span(ctx, data);
      return;
    }
    std::span<const uint8_t> schema(static_cast<const uint8_t*>(sptr), static_cast<size_t>(slen));
    auto res = attach_schema_bytes(data, schema);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_attach_schema: internal error", -1);
  }
}

// ============================================================================
// Zero-decode path extractors
// ============================================================================

enum class GetKind : uint8_t {
  Uint,
  Int,
  Float,
  Text,
  Bytes,
  Bool,
  SubMsg,
  WireType,
};

template <GetKind Kind>
OMNIBUF_ALWAYS_INLINE inline void emit_fast_leaf_value(sqlite3_context* ctx,
                                                const FastLeafResult& res) noexcept {
  const uint8_t wt = res.wire_type();
  const size_t len = res.len();
  if constexpr (Kind == GetKind::Text) {
    if (wt != omnibuf::WireString) [[unlikely]] {
      sqlite3_result_null(ctx);
      return;
    }
    if (!omnibuf::is_valid_utf8({res.ptr, len})) [[unlikely]] {
      sqlite3_result_error(ctx, "omnibuf: invalid UTF-8 in WireString", -1);
      return;
    }
    if (len == 0) {
      sqlite3_result_text(ctx, "", 0, SQLITE_STATIC);
    } else if (len <= static_cast<size_t>(std::numeric_limits<int>::max())) [[likely]] {
      sqlite3_result_text(ctx, reinterpret_cast<const char*>(res.ptr), static_cast<int>(len),
                          SQLITE_TRANSIENT);
    } else {
      sqlite3_result_text64(ctx, reinterpret_cast<const char*>(res.ptr),
                            static_cast<sqlite3_uint64>(len), SQLITE_TRANSIENT, SQLITE_UTF8);
    }
  } else if constexpr (Kind == GetKind::Bytes) {
    if (wt != omnibuf::WireBytes) [[unlikely]] {
      sqlite3_result_null(ctx);
      return;
    }
    if (len == 0) {
      sqlite3_result_blob(ctx, "", 0, SQLITE_STATIC);
    } else if (len <= static_cast<size_t>(std::numeric_limits<int>::max())) [[likely]] {
      sqlite3_result_blob(ctx, res.ptr, static_cast<int>(len), SQLITE_TRANSIENT);
    } else {
      sqlite3_result_blob64(ctx, res.ptr, static_cast<sqlite3_uint64>(len), SQLITE_TRANSIENT);
    }
  } else if constexpr (Kind == GetKind::SubMsg) {
    if (wt != omnibuf::WireSubMsg) [[unlikely]] {
      sqlite3_result_null(ctx);
      return;
    }
    if (len == 0) {
      sqlite3_result_blob(ctx, "", 0, SQLITE_STATIC);
    } else if (len <= static_cast<size_t>(std::numeric_limits<int>::max())) [[likely]] {
      sqlite3_result_blob(ctx, res.ptr, static_cast<int>(len), SQLITE_TRANSIENT);
    } else {
      sqlite3_result_blob64(ctx, res.ptr, static_cast<sqlite3_uint64>(len), SQLITE_TRANSIENT);
    }
  } else if constexpr (Kind == GetKind::Uint) {
    uint64_t val = 0;
    if (wt == omnibuf::WireUint) [[likely]] {
      val = fast::decode_varint_exact(res.ptr, len);
    } else if (wt == omnibuf::WireFixed32) {
      val = omnibuf::read_u32_le(res.ptr);
    } else if (wt == omnibuf::WireFixed64) {
      val = omnibuf::read_u64_le(res.ptr);
    } else {
      sqlite3_result_null(ctx);
      return;
    }
    if (val > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) [[unlikely]] {
      sqlite3_result_error(ctx, "omnibuf_get_uint: unsigned integer exceeds SQLite int64 range",
                           -1);
      return;
    }
    sqlite3_result_int64(ctx, static_cast<sqlite3_int64>(val));
  } else if constexpr (Kind == GetKind::Int) {
    int64_t val = 0;
    if (wt == omnibuf::WireSint) [[likely]] {
      val = omnibuf::decode_zigzag(fast::decode_varint_exact(res.ptr, len));
    } else if (wt == omnibuf::WireSfixed32) {
      val = static_cast<int64_t>(static_cast<int32_t>(omnibuf::read_u32_le(res.ptr)));
    } else if (wt == omnibuf::WireSfixed64) {
      val = static_cast<int64_t>(omnibuf::read_u64_le(res.ptr));
    } else {
      sqlite3_result_null(ctx);
      return;
    }
    sqlite3_result_int64(ctx, static_cast<sqlite3_int64>(val));
  } else if constexpr (Kind == GetKind::Float) {
    double val = 0.0;
    if (wt == omnibuf::WireFloat64) [[likely]] {
      val = omnibuf::bits_to_float64(omnibuf::read_u64_le(res.ptr));
    } else if (wt == omnibuf::WireFloat32) {
      val = static_cast<double>(omnibuf::bits_to_float32(omnibuf::read_u32_le(res.ptr)));
    } else {
      sqlite3_result_null(ctx);
      return;
    }
    sqlite3_result_double(ctx, val);
  } else if constexpr (Kind == GetKind::Bool) {
    if (wt == omnibuf::WireBoolTrue) {
      sqlite3_result_int(ctx, 1);
    } else if (wt == omnibuf::WireBoolFalse) {
      sqlite3_result_int(ctx, 0);
    } else {
      sqlite3_result_null(ctx);
    }
  } else if constexpr (Kind == GetKind::WireType) {
    const char* name = wire_type_name(wt);
    if (name == nullptr) [[unlikely]] {
      sqlite3_result_error(ctx, "omnibuf: unknown wire type", -1);
      return;
    }
    sqlite3_result_text(ctx, name, -1, SQLITE_STATIC);
  }
}

template <GetKind Kind>
OMNIBUF_NOINLINE void run_slow_getter_steps(sqlite3_context* ctx,
                                            std::span<const uint8_t> data,
                                            std::span<const PathStep> steps,
                                            const char* fn_name,
                                            std::span<const uint8_t> external_schema = {}) noexcept {
  try {
    if constexpr (Kind == GetKind::Uint) {
      auto res = get_uint_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().has_value()) {
        sqlite3_result_null(ctx);
      } else {
        sqlite3_result_int64(ctx, *res.value());
      }
    } else if constexpr (Kind == GetKind::Int) {
      auto res = get_int_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().has_value()) {
        sqlite3_result_null(ctx);
      } else {
        sqlite3_result_int64(ctx, *res.value());
      }
    } else if constexpr (Kind == GetKind::Float) {
      auto res = get_float_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().has_value()) {
        sqlite3_result_null(ctx);
      } else {
        sqlite3_result_double(ctx, *res.value());
      }
    } else if constexpr (Kind == GetKind::Text) {
      auto res = get_text_view_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().found) {
        sqlite3_result_null(ctx);
      } else {
        result_text(ctx, res.value().view);
      }
    } else if constexpr (Kind == GetKind::Bytes) {
      auto res = get_bytes_view_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().found) {
        sqlite3_result_null(ctx);
      } else {
        result_blob_span(ctx, res.value().view);
      }
    } else if constexpr (Kind == GetKind::Bool) {
      auto res = get_bool_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().has_value()) {
        sqlite3_result_null(ctx);
      } else {
        sqlite3_result_int(ctx, *res.value() ? 1 : 0);
      }
    } else if constexpr (Kind == GetKind::SubMsg) {
      auto res = get_submsg_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().has_value()) {
        sqlite3_result_null(ctx);
      } else {
        result_blob(ctx, *res.value());
      }
    } else if constexpr (Kind == GetKind::WireType) {
      auto res = get_wire_type_path(data, steps, external_schema);
      if (!res) {
        sqlite3_result_error(ctx, res.error().c_str(), -1);
      } else if (!res.value().has_value()) {
        sqlite3_result_null(ctx);
      } else {
        sqlite3_result_text(ctx, *res.value(), -1, SQLITE_STATIC);
      }
    }
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    std::string msg = std::string(fn_name) + ": internal error";
    sqlite3_result_error(ctx, msg.c_str(), -1);
  }
}

OMNIBUF_NOINLINE void error_min_two_args(sqlite3_context* ctx, const char* fn_name) noexcept {
  try {
    std::string msg = std::string(fn_name) + " expects at least 2 arguments (payload, path...)";
    sqlite3_result_error(ctx, msg.c_str(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf: expects at least 2 arguments", -1);
  }
}

template <GetKind Kind>
OMNIBUF_NOINLINE void run_cached_path_slow_or_init(sqlite3_context* ctx,
                                                   int argc,
                                                   sqlite3_value** argv,
                                                   const uint8_t* ptr,
                                                   size_t len,
                                                   const char* fn_name) noexcept {
  constexpr bool kMergeSubmsg = (Kind == GetKind::SubMsg);
  try {
    if (argc == 2) {
      auto parsed = std::make_unique<CachedPath>();
      bool path_null = false;
      if (!parse_path_args(ctx, argc, argv, 1, parsed->steps, path_null)) return;
      if (path_null) {
        sqlite3_result_null(ctx);
        return;
      }
      parsed->finalize(argc);
      CachedPath* raw = parsed.get();
      if (raw->all_numeric) {
        const auto res = fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
            ptr, len, 0, raw->numeric_ids, raw->depth);
        const auto st = res.status();
        if (st == FastLocateStatus::Found) {
          emit_fast_leaf_value<Kind>(ctx, res);
        } else if (st == FastLocateStatus::NotFound) {
          sqlite3_result_null(ctx);
        } else if (st == FastLocateStatus::Corrupt) {
          sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
        } else {
          run_slow_getter_steps<Kind>(ctx, {ptr, len}, raw->steps, fn_name);
        }
      } else {
        const auto f0 = raw->lookup_f0(ptr, len);
        if (f0.corrupt) {
          sqlite3_result_error(ctx, "omnibuf: corrupt Field #0 SchemaMeta", -1);
        } else if (f0.hit_resolved) {
          const auto res = fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
              ptr, len, f0.f0_end, f0.ids, raw->depth);
          const auto st = res.status();
          if (st == FastLocateStatus::Found) {
            emit_fast_leaf_value<Kind>(ctx, res);
          } else if (st == FastLocateStatus::NotFound) {
            sqlite3_result_null(ctx);
          } else if (st == FastLocateStatus::Corrupt) {
            sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
          } else {
            run_slow_getter_steps<Kind>(ctx, {ptr, len}, raw->steps, fn_name);
          }
        } else {
          run_slow_getter_steps<Kind>(ctx, {ptr, len}, raw->steps, fn_name);
        }
      }
      sqlite3_set_auxdata(ctx, 1, parsed.release(), delete_cached_path);
      return;
    }

    // Variadic path with non-integer arguments (e.g. 'location', 'city' or 9, 'city').
    // Check whether all variadic args 1..argc-1 are query-constant via sentinel auxdata.
    auto* cached = static_cast<CachedPath*>(sqlite3_get_auxdata(ctx, 1));
    if (cached != nullptr && cached->argc == argc) {
      bool all_const = true;
      for (int i = 2; i < argc; ++i) {
        if (sqlite3_get_auxdata(ctx, i) == nullptr) {
          all_const = false;
          break;
        }
      }
      if (all_const) {
        if (cached->all_numeric) {
          const auto res = fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
              ptr, len, 0, cached->numeric_ids, cached->depth);
          const auto st = res.status();
          if (st == FastLocateStatus::Found) {
            emit_fast_leaf_value<Kind>(ctx, res);
            return;
          }
          if (st == FastLocateStatus::NotFound) {
            sqlite3_result_null(ctx);
            return;
          }
          if (st == FastLocateStatus::Corrupt) {
            sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
            return;
          }
        } else {
          const auto f0 = cached->lookup_f0(ptr, len);
          if (f0.corrupt) {
            sqlite3_result_error(ctx, "omnibuf: corrupt Field #0 SchemaMeta", -1);
            return;
          }
          if (f0.hit_resolved) {
            const auto res = fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
                ptr, len, f0.f0_end, f0.ids, cached->depth);
            const auto st = res.status();
            if (st == FastLocateStatus::Found) {
              emit_fast_leaf_value<Kind>(ctx, res);
              return;
            }
            if (st == FastLocateStatus::NotFound) {
              sqlite3_result_null(ctx);
              return;
            }
            if (st == FastLocateStatus::Corrupt) {
              sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
              return;
            }
          }
        }
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
        return;
      }
    }

    // Fresh parse (first call or non-constant variadic args).
    auto parsed = std::make_unique<CachedPath>();
    bool path_null = false;
    if (!parse_path_args(ctx, argc, argv, 1, parsed->steps, path_null)) return;
    if (path_null) {
      sqlite3_result_null(ctx);
      return;
    }
    parsed->finalize(argc);
    if (parsed->all_numeric) {
      const auto res = fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
          ptr, len, 0, parsed->numeric_ids, parsed->depth);
      const auto st = res.status();
      if (st == FastLocateStatus::Found) {
        emit_fast_leaf_value<Kind>(ctx, res);
      } else if (st == FastLocateStatus::NotFound) {
        sqlite3_result_null(ctx);
      } else if (st == FastLocateStatus::Corrupt) {
        sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
      } else {
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, parsed->steps, fn_name);
      }
    } else {
      const auto f0 = parsed->lookup_f0(ptr, len);
      if (f0.corrupt) {
        sqlite3_result_error(ctx, "omnibuf: corrupt Field #0 SchemaMeta", -1);
      } else if (f0.hit_resolved) {
        const auto res = fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
            ptr, len, f0.f0_end, f0.ids, parsed->depth);
        const auto st = res.status();
        if (st == FastLocateStatus::Found) {
          emit_fast_leaf_value<Kind>(ctx, res);
        } else if (st == FastLocateStatus::NotFound) {
          sqlite3_result_null(ctx);
        } else if (st == FastLocateStatus::Corrupt) {
          sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
        } else {
          run_slow_getter_steps<Kind>(ctx, {ptr, len}, parsed->steps, fn_name);
        }
      } else {
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, parsed->steps, fn_name);
      }
    }

    // Only attempt to install auxdata on the first call (cached == nullptr) to avoid churning
    // allocations when arg 1 is constant and another variadic arg is dynamic.
    if (cached == nullptr) {
      sqlite3_set_auxdata(ctx, 1, parsed.release(), delete_cached_path);
      for (int i = 2; i < argc; ++i) {
        sqlite3_set_auxdata(ctx, i, &g_const_arg_sentinel, nullptr);
      }
    }
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    std::string msg = std::string(fn_name) + ": internal error";
    sqlite3_result_error(ctx, msg.c_str(), -1);
  }
}

template <GetKind Kind>
OMNIBUF_NOINLINE void dispatch_variadic_dynamic_int(sqlite3_context* ctx,
                                                    int argc,
                                                    sqlite3_value** argv,
                                                    const uint8_t* ptr,
                                                    size_t len,
                                                    const char* fn_name) noexcept {
  constexpr bool kMergeSubmsg = (Kind == GetKind::SubMsg);
  const size_t depth = static_cast<size_t>(argc - 1);
  if (depth <= kMaxPathDepth) [[likely]] {
    uint32_t ids[kMaxPathDepth];
    bool all_int = true;
    for (size_t i = 0; i < depth; ++i) {
      sqlite3_value* v = argv[static_cast<int>(i + 1)];
      if (sqlite3_value_type(v) != SQLITE_INTEGER) [[unlikely]] {
        all_int = false;
        break;
      }
      const sqlite3_int64 n = sqlite3_value_int64(v);
      if (n <= 0 || n > static_cast<sqlite3_int64>(omnibuf::MAX_FIELD_NUMBER)) [[unlikely]] {
        sqlite3_result_error(ctx, "omnibuf: field number out of range (1..536870911)", -1);
        return;
      }
      ids[i] = static_cast<uint32_t>(n);
    }
    if (all_int) [[likely]] {
      const auto res =
          fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(ptr, len, 0, ids, depth);
      const auto st = res.status();
      if (st == FastLocateStatus::Found) [[likely]] {
        emit_fast_leaf_value<Kind>(ctx, res);
        return;
      }
      if (st == FastLocateStatus::NotFound) {
        sqlite3_result_null(ctx);
        return;
      }
      if (st == FastLocateStatus::Corrupt) {
        sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
        return;
      }
      try {
        std::vector<PathStep> steps;
        steps.reserve(depth);
        for (size_t i = 0; i < depth; ++i) {
          steps.push_back(PathStep{ids[i], {}, true});
        }
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, steps, fn_name);
      } catch (...) {
        sqlite3_result_error(ctx, "omnibuf: out of memory", -1);
      }
      return;
    }
  }
  run_cached_path_slow_or_init<Kind>(ctx, argc, argv, ptr, len, fn_name);
}

template <GetKind Kind>
OMNIBUF_NOINLINE void dispatch_variadic_getter(sqlite3_context* ctx,
                                               int argc,
                                               sqlite3_value** argv,
                                               const uint8_t* ptr,
                                               size_t len,
                                               const char* fn_name) noexcept {
  constexpr bool kMergeSubmsg = (Kind == GetKind::SubMsg);
  // Fast path: constant variadic path cached via auxdata on arg 1 + sentinels on args 2..argc-1
  // (zero stack array, zero stack canary, handles both numeric (9, 3) and named ('location', 'city')).
  auto* cached = static_cast<CachedPath*>(sqlite3_get_auxdata(ctx, 1));
  if (cached != nullptr && cached->argc == argc) [[likely]] {
    bool all_const = true;
    for (int i = 2; i < argc; ++i) {
      if (sqlite3_get_auxdata(ctx, i) == nullptr) [[unlikely]] {
        all_const = false;
        break;
      }
    }
    if (all_const) [[likely]] {
      if (cached->all_numeric) {
        const auto res = fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
            ptr, len, 0, cached->numeric_ids, cached->depth);
        const auto st = res.status();
        if (st == FastLocateStatus::Found) [[likely]] {
          emit_fast_leaf_value<Kind>(ctx, res);
          return;
        }
        if (st == FastLocateStatus::NotFound) {
          sqlite3_result_null(ctx);
          return;
        }
        if (st == FastLocateStatus::Corrupt) {
          sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
          return;
        }
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
        return;
      }
      const auto f0 = cached->lookup_f0(ptr, len);
      if (f0.hit_resolved) [[likely]] {
        const auto res = fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
            ptr, len, f0.f0_end, f0.ids, cached->depth);
        const auto st = res.status();
        if (st == FastLocateStatus::Found) [[likely]] {
          emit_fast_leaf_value<Kind>(ctx, res);
          return;
        }
        if (st == FastLocateStatus::NotFound) {
          sqlite3_result_null(ctx);
          return;
        }
        if (st == FastLocateStatus::Corrupt) {
          sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
          return;
        }
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
        return;
      }
      if (f0.corrupt) [[unlikely]] {
        sqlite3_result_error(ctx, "omnibuf: corrupt Field #0 SchemaMeta", -1);
        return;
      }
      run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
      return;
    }
    // At least one variadic argument is dynamic (not query-constant): use stack fast path for ints.
    dispatch_variadic_dynamic_int<Kind>(ctx, argc, argv, ptr, len, fn_name);
    return;
  }

  // First call: parse & install auxdata for constant variadic paths.
  run_cached_path_slow_or_init<Kind>(ctx, argc, argv, ptr, len, fn_name);
}

template <GetKind Kind>
OMNIBUF_ALWAYS_INLINE inline void dispatch_two_arg_with_cached(sqlite3_context* ctx,
                                                               CachedPath* cached,
                                                               const uint8_t* ptr,
                                                               size_t len,
                                                               const char* fn_name) noexcept {
  constexpr bool kMergeSubmsg = (Kind == GetKind::SubMsg);
  if (cached->all_numeric) {
    const auto res = fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
        ptr, len, 0, cached->numeric_ids, cached->depth);
    const auto st = res.status();
    if (st == FastLocateStatus::Found) [[likely]] {
      emit_fast_leaf_value<Kind>(ctx, res);
      return;
    }
    if (st == FastLocateStatus::NotFound) {
      sqlite3_result_null(ctx);
      return;
    }
    if (st == FastLocateStatus::Corrupt) {
      sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
      return;
    }
    run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
    return;
  }

  // Named or hybrid path: check Field #0 MRU cache (O(1) memcmp on leading Field #0).
  const auto f0 = cached->lookup_f0(ptr, len);
  if (f0.hit_resolved) [[likely]] {
    const auto res = fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
        ptr, len, f0.f0_end, f0.ids, cached->depth);
    const auto st = res.status();
    if (st == FastLocateStatus::Found) [[likely]] {
      emit_fast_leaf_value<Kind>(ctx, res);
      return;
    }
    if (st == FastLocateStatus::NotFound) {
      sqlite3_result_null(ctx);
      return;
    }
    if (st == FastLocateStatus::Corrupt) {
      sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
      return;
    }
    run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
    return;
  }
  if (f0.corrupt) [[unlikely]] {
    sqlite3_result_error(ctx, "omnibuf: corrupt Field #0 SchemaMeta", -1);
    return;
  }
  run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name);
}

template <GetKind Kind>
OMNIBUF_NOINLINE void run_external_schema_init_or_slow(sqlite3_context* ctx,
                                                       sqlite3_value** argv,
                                                       const uint8_t* ptr,
                                                       size_t len,
                                                       const char* fn_name) noexcept {
  constexpr bool kMergeSubmsg = (Kind == GetKind::SubMsg);
  try {
    auto parsed = std::make_unique<CachedPath>();
    bool path_null = false;
    if (!parse_path_args(ctx, 2, argv, 1, parsed->steps, path_null)) return;
    if (path_null) {
      sqlite3_result_null(ctx);
      return;
    }
    parsed->finalize(2);
    CachedPath* raw = parsed.get();

    const uint8_t* sptr = static_cast<const uint8_t*>(sqlite3_value_blob(argv[2]));
    const int raw_slen = sqlite3_value_bytes(argv[2]);
    const size_t slen = raw_slen > 0 ? static_cast<size_t>(raw_slen) : 0u;

    auto ext_aux = std::make_unique<CachedExtSchemaAux>();
    ext_aux->owner_path = raw;
    ext_aux->depth = raw->depth;

    if (slen == 0u) {
      ext_aux->is_empty_schema = true;
      dispatch_two_arg_with_cached<Kind>(ctx, raw, ptr, len, fn_name);
    } else {
      const auto ext = raw->lookup_ext_schema(sptr, slen);
      if (ext.corrupt) {
        sqlite3_result_error(ctx, "omnibuf: invalid or corrupt external Field #0 schema", -1);
        return;
      }
      ext_aux->resolved_ok = ext.hit_resolved;
      if (ext.hit_resolved) {
        std::memcpy(ext_aux->ids, ext.ids, raw->depth * sizeof(uint32_t));
        const auto res = raw->all_numeric
            ? fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(ptr, len, 0, ext.ids, raw->depth)
            : fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(ptr, len, 0, ext.ids, raw->depth);
        const auto st = res.status();
        if (st == FastLocateStatus::Found) {
          emit_fast_leaf_value<Kind>(ctx, res);
        } else if (st == FastLocateStatus::NotFound) {
          sqlite3_result_null(ctx);
        } else if (st == FastLocateStatus::Corrupt) {
          sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
        } else {
          run_slow_getter_steps<Kind>(ctx, {ptr, len}, raw->steps, fn_name, {sptr, slen});
        }
      } else {
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, raw->steps, fn_name, {sptr, slen});
      }
    }

    sqlite3_set_auxdata(ctx, 1, parsed.release(), delete_cached_path);
    if (sqlite3_get_auxdata(ctx, 1) == raw) {
      sqlite3_set_auxdata(ctx, 2, ext_aux.release(), delete_cached_ext_schema);
      raw->ext_aux_retained = (sqlite3_get_auxdata(ctx, 2) != nullptr);
    }
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    std::string msg = std::string(fn_name) + ": internal error";
    sqlite3_result_error(ctx, msg.c_str(), -1);
  }
}

template <GetKind Kind>
OMNIBUF_ALWAYS_INLINE inline void dispatch_external_schema_getter(sqlite3_context* ctx,
                                                                  sqlite3_value** argv,
                                                                  const uint8_t* ptr,
                                                                  size_t len,
                                                                  const char* fn_name) noexcept {
  constexpr bool kMergeSubmsg = (Kind == GetKind::SubMsg);
  auto* cached = static_cast<CachedPath*>(sqlite3_get_auxdata(ctx, 1));
  if (cached != nullptr && cached->argc == 2) [[likely]] {
    // Ultra-hot path A: constant / scalar-subquery schema cached in arg 2 auxdata (ZERO memcmp!).
    if (cached->ext_aux_retained) {
      auto* ext_aux = static_cast<CachedExtSchemaAux*>(sqlite3_get_auxdata(ctx, 2));
      if (ext_aux != nullptr && ext_aux->owner_path == cached) [[likely]] {
        if (ext_aux->is_empty_schema) [[unlikely]] {
          dispatch_two_arg_with_cached<Kind>(ctx, cached, ptr, len, fn_name);
          return;
        }
        if (ext_aux->resolved_ok) [[likely]] {
          const auto res = cached->all_numeric
              ? fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
                    ptr, len, 0, ext_aux->ids, ext_aux->depth)
              : fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
                    ptr, len, 0, ext_aux->ids, ext_aux->depth);
          const auto st = res.status();
          if (st == FastLocateStatus::Found) [[likely]] {
            emit_fast_leaf_value<Kind>(ctx, res);
            return;
          }
          if (st == FastLocateStatus::NotFound) {
            sqlite3_result_null(ctx);
            return;
          }
          if (st == FastLocateStatus::Corrupt) {
            sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
            return;
          }
        }
        const uint8_t* sptr = static_cast<const uint8_t*>(sqlite3_value_blob(argv[2]));
        const int raw_slen = sqlite3_value_bytes(argv[2]);
        const size_t slen = raw_slen > 0 ? static_cast<size_t>(raw_slen) : 0u;
        run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name, {sptr, slen});
        return;
      }
    }

    // Hot path B: JOIN column schema (e.g. s.meta) with constant path in arg 1 auxdata.
    const uint8_t* sptr = static_cast<const uint8_t*>(sqlite3_value_blob(argv[2]));
    const int raw_slen = sqlite3_value_bytes(argv[2]);
    const size_t slen = raw_slen > 0 ? static_cast<size_t>(raw_slen) : 0u;
    if (slen == 0u) [[unlikely]] {
      dispatch_two_arg_with_cached<Kind>(ctx, cached, ptr, len, fn_name);
      return;
    }
    const auto ext = cached->lookup_ext_schema(sptr, slen);
    if (ext.hit_resolved) [[likely]] {
      const auto res = cached->all_numeric
          ? fast::fast_locate_numeric_leaf<false, kMergeSubmsg>(
                ptr, len, 0, ext.ids, cached->depth)
          : fast::fast_locate_numeric_leaf<true, kMergeSubmsg>(
                ptr, len, 0, ext.ids, cached->depth);
      const auto st = res.status();
      if (st == FastLocateStatus::Found) [[likely]] {
        emit_fast_leaf_value<Kind>(ctx, res);
        return;
      }
      if (st == FastLocateStatus::NotFound) {
        sqlite3_result_null(ctx);
        return;
      }
      if (st == FastLocateStatus::Corrupt) {
        sqlite3_result_error(ctx, "omnibuf: corrupt packet", -1);
        return;
      }
      run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name, {sptr, slen});
      return;
    }
    if (ext.corrupt) [[unlikely]] {
      sqlite3_result_error(ctx, "omnibuf: invalid or corrupt external Field #0 schema", -1);
      return;
    }
    run_slow_getter_steps<Kind>(ctx, {ptr, len}, cached->steps, fn_name, {sptr, slen});
    return;
  }

  run_external_schema_init_or_slow<Kind>(ctx, argv, ptr, len, fn_name);
}

template <GetKind Kind>
OMNIBUF_ALWAYS_INLINE inline void dispatch_fast_getter(sqlite3_context* ctx,
                                                int argc,
                                                sqlite3_value** argv,
                                                const char* fn_name) noexcept {
  if (argc < 2) [[unlikely]] {
    error_min_two_args(ctx, fn_name);
    return;
  }

  const int t0 = sqlite3_value_type(argv[0]);
  if (t0 != SQLITE_BLOB) [[unlikely]] {
    if (t0 == SQLITE_NULL) {
      sqlite3_result_null(ctx);
    } else {
      sqlite3_result_error(ctx, "omnibuf: payload must be a BLOB", -1);
    }
    return;
  }
  const uint8_t* ptr = static_cast<const uint8_t*>(sqlite3_value_blob(argv[0]));
  const int raw_len = sqlite3_value_bytes(argv[0]);
  const size_t len = raw_len > 0 ? static_cast<size_t>(raw_len) : 0u;

  // Hot path 1: single path argument ('9.3', 'location.city', or single integer 9)
  // cached in SQLite auxdata with zero-alloc numeric walker + Field #0 MRU cache.
  if (argc == 2) [[likely]] {
    auto* cached = static_cast<CachedPath*>(sqlite3_get_auxdata(ctx, 1));
    if (cached != nullptr && cached->argc == 2) [[likely]] {
      dispatch_two_arg_with_cached<Kind>(ctx, cached, ptr, len, fn_name);
      return;
    }

    run_cached_path_slow_or_init<Kind>(ctx, 2, argv, ptr, len, fn_name);
    return;
  }

  // Hot path 2: 3-arg call with external Field #0 schema BLOB (or NULL fallback to 2-arg).
  if (argc == 3) {
    const int t2 = sqlite3_value_type(argv[2]);
    if (t2 == SQLITE_BLOB) [[likely]] {
      dispatch_external_schema_getter<Kind>(ctx, argv, ptr, len, fn_name);
      return;
    }
    if (t2 == SQLITE_NULL) {
      auto* cached = static_cast<CachedPath*>(sqlite3_get_auxdata(ctx, 1));
      if (cached != nullptr && cached->argc == 2) [[likely]] {
        dispatch_two_arg_with_cached<Kind>(ctx, cached, ptr, len, fn_name);
        return;
      }
      run_cached_path_slow_or_init<Kind>(ctx, 2, argv, ptr, len, fn_name);
      return;
    }
  }

  dispatch_variadic_getter<Kind>(ctx, argc, argv, ptr, len, fn_name);
}

void fn_omnibuf_get_uint(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::Uint>(ctx, argc, argv, "omnibuf_get_uint");
}

void fn_omnibuf_get_int(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::Int>(ctx, argc, argv, "omnibuf_get_int");
}

void fn_omnibuf_get_float(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::Float>(ctx, argc, argv, "omnibuf_get_float");
}

void fn_omnibuf_get_text(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::Text>(ctx, argc, argv, "omnibuf_get_text");
}

void fn_omnibuf_get_bytes(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::Bytes>(ctx, argc, argv, "omnibuf_get_bytes");
}

void fn_omnibuf_get_bool(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::Bool>(ctx, argc, argv, "omnibuf_get_bool");
}

void fn_omnibuf_get_submsg(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::SubMsg>(ctx, argc, argv, "omnibuf_get_submsg");
}

void fn_omnibuf_wire_type(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  dispatch_fast_getter<GetKind::WireType>(ctx, argc, argv, "omnibuf_wire_type");
}

// ============================================================================
// In-place wire splicing functions
// ============================================================================

[[nodiscard]] bool extract_splice_field_num(sqlite3_context* ctx,
                                            std::span<const uint8_t> packet,
                                            sqlite3_value* arg,
                                            uint32_t& out_fnum,
                                            bool& is_null) {
  const int t = sqlite3_value_type(arg);
  if (t == SQLITE_NULL) {
    is_null = true;
    return true;
  }
  is_null = false;
  if (t == SQLITE_INTEGER) {
    const sqlite3_int64 n = sqlite3_value_int64(arg);
    if (n <= 0 || n > static_cast<sqlite3_int64>(omnibuf::MAX_FIELD_NUMBER)) {
      sqlite3_result_error(ctx, "omnibuf: field number out of range (1..536870911)", -1);
      return false;
    }
    out_fnum = static_cast<uint32_t>(n);
    return true;
  }
  if (t == SQLITE_TEXT) {
    const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(arg));
    const int len = sqlite3_value_bytes(arg);
    std::string_view sv(txt ? txt : "", len > 0 ? static_cast<size_t>(len) : 0u);
    auto res = resolve_splice_field_num(packet, sv);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return false;
    }
    out_fnum = res.value();
    return true;
  }
  sqlite3_result_error(ctx, "omnibuf: field_num must be INTEGER or TEXT", -1);
  return false;
}

void fn_omnibuf_splice_uint(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 3) {
    sqlite3_result_error(ctx, "omnibuf_splice_uint expects 3 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null || sqlite3_value_type(argv[2]) == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    if (sqlite3_value_type(argv[2]) != SQLITE_INTEGER) {
      sqlite3_result_error(ctx, "omnibuf_splice_uint: value must be a non-negative integer", -1);
      return;
    }
    const sqlite3_int64 v = sqlite3_value_int64(argv[2]);
    if (v < 0) {
      sqlite3_result_error(ctx, "omnibuf_splice_uint: value cannot be negative", -1);
      return;
    }
    auto res = splice_uint(data, fnum, static_cast<uint64_t>(v));
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_uint: internal error", -1);
  }
}

void fn_omnibuf_splice_int(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 3) {
    sqlite3_result_error(ctx, "omnibuf_splice_int expects 3 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null || sqlite3_value_type(argv[2]) == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    if (sqlite3_value_type(argv[2]) != SQLITE_INTEGER) {
      sqlite3_result_error(ctx, "omnibuf_splice_int: value must be an integer", -1);
      return;
    }
    auto res = splice_int(data, fnum, sqlite3_value_int64(argv[2]));
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_int: internal error", -1);
  }
}

void fn_omnibuf_splice_float(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 3) {
    sqlite3_result_error(ctx, "omnibuf_splice_float expects 3 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null || sqlite3_value_type(argv[2]) == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    const int vt = sqlite3_value_type(argv[2]);
    if (vt != SQLITE_FLOAT && vt != SQLITE_INTEGER) {
      sqlite3_result_error(ctx, "omnibuf_splice_float: value must be numeric", -1);
      return;
    }
    auto res = splice_float(data, fnum, sqlite3_value_double(argv[2]));
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_float: internal error", -1);
  }
}

void fn_omnibuf_splice_text(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 3) {
    sqlite3_result_error(ctx, "omnibuf_splice_text expects 3 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null || sqlite3_value_type(argv[2]) == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    if (sqlite3_value_type(argv[2]) != SQLITE_TEXT) {
      sqlite3_result_error(ctx, "omnibuf_splice_text: value must be TEXT", -1);
      return;
    }
    const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(argv[2]));
    const int len = sqlite3_value_bytes(argv[2]);
    std::string_view sv(txt ? txt : "", len > 0 ? static_cast<size_t>(len) : 0u);
    auto res = splice_text(data, fnum, sv);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_text: internal error", -1);
  }
}

void fn_omnibuf_splice_bytes(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 3) {
    sqlite3_result_error(ctx, "omnibuf_splice_bytes expects 3 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null || sqlite3_value_type(argv[2]) == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    if (sqlite3_value_type(argv[2]) != SQLITE_BLOB) {
      sqlite3_result_error(ctx, "omnibuf_splice_bytes: value must be BLOB", -1);
      return;
    }
    const int len = sqlite3_value_bytes(argv[2]);
    std::span<const uint8_t> val_span;
    if (len > 0) {
      val_span = std::span<const uint8_t>(static_cast<const uint8_t*>(sqlite3_value_blob(argv[2])),
                                          static_cast<size_t>(len));
    }
    auto res = splice_bytes(data, fnum, val_span);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_bytes: internal error", -1);
  }
}

void fn_omnibuf_splice_bool(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 3) {
    sqlite3_result_error(ctx, "omnibuf_splice_bool expects 3 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null || sqlite3_value_type(argv[2]) == SQLITE_NULL) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    if (sqlite3_value_type(argv[2]) != SQLITE_INTEGER) {
      sqlite3_result_error(ctx, "omnibuf_splice_bool: value must be an integer (0 or 1)", -1);
      return;
    }
    auto res = splice_bool(data, fnum, sqlite3_value_int64(argv[2]) != 0);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_bool: internal error", -1);
  }
}

void fn_omnibuf_splice_clear(sqlite3_context* ctx, int argc, sqlite3_value** argv) noexcept {
  if (argc != 2) {
    sqlite3_result_error(ctx, "omnibuf_splice_clear expects 2 arguments", -1);
    return;
  }
  try {
    std::span<const uint8_t> data;
    bool is_null = false;
    if (!extract_blob_arg(ctx, argv[0], data, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    uint32_t fnum = 0;
    if (!extract_splice_field_num(ctx, data, argv[1], fnum, is_null)) return;
    if (is_null) {
      sqlite3_result_null(ctx);
      return;
    }
    auto res = splice_clear(data, fnum);
    if (!res) {
      sqlite3_result_error(ctx, res.error().c_str(), -1);
      return;
    }
    result_blob(ctx, res.value());
  } catch (const std::exception& e) {
    sqlite3_result_error(ctx, e.what(), -1);
  } catch (...) {
    sqlite3_result_error(ctx, "omnibuf_splice_clear: internal error", -1);
  }
}

// ============================================================================
// Eponymous-only virtual table: omnibuf_each(blob[, path])
// ============================================================================

struct OmniBufEachVtab {
  sqlite3_vtab base{};
};

struct OmniBufEachCursor {
  sqlite3_vtab_cursor base{};
  std::vector<EachRow> rows;
  size_t index = 0;
};

constexpr int kColFieldNum = 0;
constexpr int kColName = 1;
constexpr int kColWireType = 2;
constexpr int kColValue = 3;
constexpr int kColRawBytes = 4;
constexpr int kColBlob = 5;
constexpr int kColPath = 6;

void set_vtab_error(sqlite3_vtab* vtab, const char* msg) noexcept {
  sqlite3_free(vtab->zErrMsg);
  vtab->zErrMsg = sqlite3_mprintf("%s", msg);
}

int each_connect(sqlite3* db,
                 void*,
                 int,
                 const char* const*,
                 sqlite3_vtab** ppVtab,
                 char**) noexcept {
  const int rc = sqlite3_declare_vtab(
      db,
      "CREATE TABLE x("
      "field_num INTEGER,"
      "name TEXT,"
      "wire_type TEXT,"
      "value ANY,"
      "raw_bytes BLOB,"
      "blob HIDDEN,"
      "path HIDDEN"
      ")");
  if (rc != SQLITE_OK) return rc;
  try {
    auto* vtab = new OmniBufEachVtab{};
    *ppVtab = &vtab->base;
    return SQLITE_OK;
  } catch (...) {
    return SQLITE_NOMEM;
  }
}

int each_disconnect(sqlite3_vtab* pVtab) noexcept {
  delete reinterpret_cast<OmniBufEachVtab*>(pVtab);
  return SQLITE_OK;
}

int each_best_index(sqlite3_vtab*, sqlite3_index_info* pIdxInfo) noexcept {
  int blob_idx = -1;
  int path_idx = -1;

  for (int i = 0; i < pIdxInfo->nConstraint; ++i) {
    const auto& c = pIdxInfo->aConstraint[i];
    if (!c.usable || c.op != SQLITE_INDEX_CONSTRAINT_EQ) continue;
    if (c.iColumn == kColBlob) {
      blob_idx = i;
    } else if (c.iColumn == kColPath) {
      path_idx = i;
    }
  }

  if (blob_idx < 0) {
    return SQLITE_CONSTRAINT;
  }

  pIdxInfo->aConstraintUsage[blob_idx].argvIndex = 1;
  pIdxInfo->aConstraintUsage[blob_idx].omit = 1;

  if (path_idx >= 0) {
    pIdxInfo->aConstraintUsage[path_idx].argvIndex = 2;
    pIdxInfo->aConstraintUsage[path_idx].omit = 1;
    pIdxInfo->idxNum = 2;
  } else {
    pIdxInfo->idxNum = 1;
  }

  pIdxInfo->estimatedCost = 10.0;
  pIdxInfo->estimatedRows = 10;
  return SQLITE_OK;
}

int each_open(sqlite3_vtab*, sqlite3_vtab_cursor** ppCursor) noexcept {
  try {
    auto* cur = new OmniBufEachCursor{};
    *ppCursor = &cur->base;
    return SQLITE_OK;
  } catch (...) {
    return SQLITE_NOMEM;
  }
}

int each_close(sqlite3_vtab_cursor* pCur) noexcept {
  delete reinterpret_cast<OmniBufEachCursor*>(pCur);
  return SQLITE_OK;
}

int each_filter(sqlite3_vtab_cursor* pCur,
                int idxNum,
                const char*,
                int argc,
                sqlite3_value** argv) noexcept {
  auto* cur = reinterpret_cast<OmniBufEachCursor*>(pCur);
  cur->rows.clear();
  cur->index = 0;

  try {
    if (argc < 1 || sqlite3_value_type(argv[0]) == SQLITE_NULL) {
      return SQLITE_OK;
    }
    if (sqlite3_value_type(argv[0]) != SQLITE_BLOB) {
      set_vtab_error(pCur->pVtab, "omnibuf_each: first argument must be a BLOB");
      return SQLITE_ERROR;
    }

    const int len = sqlite3_value_bytes(argv[0]);
    std::span<const uint8_t> packet;
    if (len > 0) {
      packet = std::span<const uint8_t>(static_cast<const uint8_t*>(sqlite3_value_blob(argv[0])),
                                        static_cast<size_t>(len));
    }

    std::vector<PathStep> steps;
    if (idxNum == 2 && argc >= 2) {
      const int pt = sqlite3_value_type(argv[1]);
      if (pt == SQLITE_NULL) {
        return SQLITE_OK;
      }
      if (pt == SQLITE_INTEGER) {
        const sqlite3_int64 n = sqlite3_value_int64(argv[1]);
        if (n <= 0 || n > static_cast<sqlite3_int64>(omnibuf::MAX_FIELD_NUMBER)) {
          set_vtab_error(pCur->pVtab, "omnibuf_each: field number out of range");
          return SQLITE_ERROR;
        }
        steps.push_back(PathStep{static_cast<uint32_t>(n), {}, true});
      } else if (pt == SQLITE_TEXT) {
        const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(argv[1]));
        const int plen = sqlite3_value_bytes(argv[1]);
        std::string_view sv(txt ? txt : "", plen > 0 ? static_cast<size_t>(plen) : 0u);
        auto pr = append_path_string(sv, steps);
        if (!pr) {
          set_vtab_error(pCur->pVtab, pr.error().c_str());
          return SQLITE_ERROR;
        }
      } else {
        set_vtab_error(pCur->pVtab, "omnibuf_each: path argument must be TEXT or INTEGER");
        return SQLITE_ERROR;
      }
    }

    auto rows_res = materialize_each(packet, steps);
    if (!rows_res) {
      set_vtab_error(pCur->pVtab, rows_res.error().c_str());
      return SQLITE_ERROR;
    }
    cur->rows = std::move(rows_res.value());
    return SQLITE_OK;
  } catch (const std::exception& e) {
    set_vtab_error(pCur->pVtab, e.what());
    return SQLITE_ERROR;
  } catch (...) {
    set_vtab_error(pCur->pVtab, "omnibuf_each: internal error");
    return SQLITE_ERROR;
  }
}

int each_next(sqlite3_vtab_cursor* pCur) noexcept {
  auto* cur = reinterpret_cast<OmniBufEachCursor*>(pCur);
  if (cur->index < cur->rows.size()) {
    ++cur->index;
  }
  return SQLITE_OK;
}

int each_eof(sqlite3_vtab_cursor* pCur) noexcept {
  const auto* cur = reinterpret_cast<const OmniBufEachCursor*>(pCur);
  return cur->index >= cur->rows.size() ? 1 : 0;
}

int each_column(sqlite3_vtab_cursor* pCur, sqlite3_context* ctx, int col) noexcept {
  const auto* cur = reinterpret_cast<const OmniBufEachCursor*>(pCur);
  if (cur->index >= cur->rows.size()) {
    sqlite3_result_null(ctx);
    return SQLITE_OK;
  }
  const auto& row = cur->rows[cur->index];
  switch (col) {
    case kColFieldNum:
      if (row.field_num.has_value()) {
        sqlite3_result_int64(ctx, *row.field_num);
      } else {
        sqlite3_result_null(ctx);
      }
      break;
    case kColName:
      if (row.name.has_value()) {
        result_text(ctx, *row.name);
      } else {
        sqlite3_result_null(ctx);
      }
      break;
    case kColWireType:
      result_text(ctx, row.wire_type);
      break;
    case kColValue:
      result_each_value(ctx, row.value);
      break;
    case kColRawBytes:
      result_blob(ctx, row.raw_bytes);
      break;
    default:
      sqlite3_result_null(ctx);
      break;
  }
  return SQLITE_OK;
}

int each_rowid(sqlite3_vtab_cursor* pCur, sqlite3_int64* pRowid) noexcept {
  const auto* cur = reinterpret_cast<const OmniBufEachCursor*>(pCur);
  *pRowid = static_cast<sqlite3_int64>(cur->index + 1);
  return SQLITE_OK;
}

sqlite3_module kOmniBufEachModule = {
    0,               // iVersion
    nullptr,         // xCreate (eponymous-only!)
    each_connect,    // xConnect
    each_best_index, // xBestIndex
    each_disconnect, // xDisconnect
    nullptr,         // xDestroy
    each_open,       // xOpen
    each_close,      // xClose
    each_filter,     // xFilter
    each_next,       // xNext
    each_eof,        // xEof
    each_column,     // xColumn
    each_rowid,      // xRowid
    nullptr,         // xUpdate
    nullptr,         // xBegin
    nullptr,         // xSync
    nullptr,         // xCommit
    nullptr,         // xRollback
    nullptr,         // xFindFunction
    nullptr,         // xRename
    nullptr,         // xSavepoint
    nullptr,         // xRelease
    nullptr,         // xRollbackTo
    nullptr,         // xShadowName
    nullptr          // xIntegrity
};

struct ScalarFnSpec {
  const char* name;
  int n_arg;
  void (*fn)(sqlite3_context*, int, sqlite3_value**);
};

}  // namespace

extern "C" OMNIBUF_SQLITE_EXPORT int sqlite3_omnibuf_init(
    sqlite3* db,
    char** pzErrMsg,
    const sqlite3_api_routines* pApi) {
  (void)pzErrMsg;
  SQLITE_EXTENSION_INIT2(pApi);

  constexpr int kFlags = SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS;

  static constexpr ScalarFnSpec kFunctions[] = {
      {"omnibuf_valid", 1, fn_omnibuf_valid},
      {"omnibuf_to_json", 1, fn_omnibuf_to_json},
      {"omnibuf_to_json", 2, fn_omnibuf_to_json},
      {"omnibuf_from_json", 1, fn_omnibuf_from_json},
      {"omnibuf_from_json", 2, fn_omnibuf_from_json},
      {"omnibuf_schema", 1, fn_omnibuf_schema},
      {"omnibuf_extract_schema", 1, fn_omnibuf_extract_schema},
      {"omnibuf_strip_schema", 1, fn_omnibuf_strip_schema},
      {"omnibuf_attach_schema", 2, fn_omnibuf_attach_schema},
      {"omnibuf_get_uint", -1, fn_omnibuf_get_uint},
      {"omnibuf_get_int", -1, fn_omnibuf_get_int},
      {"omnibuf_get_float", -1, fn_omnibuf_get_float},
      {"omnibuf_get_text", -1, fn_omnibuf_get_text},
      {"omnibuf_get_bytes", -1, fn_omnibuf_get_bytes},
      {"omnibuf_get_bool", -1, fn_omnibuf_get_bool},
      {"omnibuf_get_submsg", -1, fn_omnibuf_get_submsg},
      {"omnibuf_wire_type", -1, fn_omnibuf_wire_type},
      {"omnibuf_splice_uint", 3, fn_omnibuf_splice_uint},
      {"omnibuf_splice_int", 3, fn_omnibuf_splice_int},
      {"omnibuf_splice_float", 3, fn_omnibuf_splice_float},
      {"omnibuf_splice_text", 3, fn_omnibuf_splice_text},
      {"omnibuf_splice_bytes", 3, fn_omnibuf_splice_bytes},
      {"omnibuf_splice_bool", 3, fn_omnibuf_splice_bool},
      {"omnibuf_splice_clear", 2, fn_omnibuf_splice_clear},
  };

  for (const auto& f : kFunctions) {
    const int rc = sqlite3_create_function_v2(db, f.name, f.n_arg, kFlags, nullptr, f.fn, nullptr,
                                              nullptr, nullptr);
    if (rc != SQLITE_OK) return rc;
  }

  const int vrc = sqlite3_create_module(db, "omnibuf_each", &kOmniBufEachModule, nullptr);
  if (vrc != SQLITE_OK) return vrc;

  return SQLITE_OK;
}
