#include "base64_codec.h"

static Value errors;

static Value make_exception(Value name, Value args) {
  Value kw;
  py_split_args(args, &kw);
  if (!py_absent(kw) && zx_length(zxv_keys(kw))) {
    py_throw_val("TypeError", zx_join(name, "() takes no keyword arguments"));
  }
  Value type = zx_get(errors, name);
  Value value = zxv_invoke_values(zx_get(type, "__base__"), args);
  zx_set(value, "$type", type);
  zx_set(value, "kind", name);
  return value;
}

static Value define_error(const char *name, const char *base) {
  Value type = zxv_bind(make_exception, zx(name));
  zx_set(type, "kind", name);
  zx_set(type, "__name__", name);
  zx_set(type, "__module__", "binascii");
  zx_set(type, "__base__",
         zx_get(zxv_import("ziran/python/exceptions.c", "types"), base));
  zx_set(errors, name, type);
  return type;
}

static void invalid(const char *message) {
  zxv_throw(make_exception(zx("Error"), zx_list(message)));
}

static Value convert64(Value decode, Value args) {
  const char *names[] = {zx_truth(decode) ? "strict_mode" : "newline"};
  Value kw;
  size_t n = py_split_args(args, &kw);
  if (n != 1) {
    py_throw("TypeError", "expected one positional argument");
  }
  py_validate_keywords(kw, 0, names, 1);
  int flag = py_truth(py_arg(args, n, 1, kw, names[0], zx_bool(!zx_truth(decode))));
  return zx_truth(decode) ? decode64(zx_get(args, 0), 0, flag, zx_get(errors, "Error"))
                          : encode64(zx_get(args, 0), 0, flag);
}

static Value convert_hex(Value decode, Value args) {
  Value data = zx_get(args, 0);
  size_t length;
  int unpack = zxv_truth(decode);
  if (zx_length(args) != 1) {
    py_throw("TypeError", "expected one argument");
  }
  uint8_t *input = binary_input(data, &length, unpack);
  if (unpack && length % 2) {
    free(input);
    invalid("Odd-length string");
  }
  if (!unpack && length > SIZE_MAX / 2) {
    free(input);
    py_throw("OverflowError", "hexadecimal output too large");
  }
  size_t size = unpack ? length / 2 : length * 2;
  Value output = zxv_new_bytes(zxv_number(size));
  const char *hex = "0123456789abcdef";
  for (size_t i = 0; i < size; i++) {
    int byte;
    if (unpack) {
      int hi = zx_hex_digit(input[2 * i]), lo = zx_hex_digit(input[2 * i + 1]);
      if (hi < 0 || lo < 0) {
        free(input);
        invalid("Non-hexadecimal digit found");
      }
      byte = hi * 16 + lo;
    } else {
      byte = hex[(input[i / 2] >> (i % 2 ? 0 : 4)) & 15];
    }
    zxv_set(output, zxv_number(i), zxv_number(byte));
  }
  free(input);
  return output;
}

/* UU lines use the same six-bit grouping as Base64, with a length prefix,
 * a contiguous alphabet and zero-filled final groups instead of '='. */
static uint8_t uu_char(unsigned digit, int tick) {
  digit &= 63;
  return tick && !digit ? '`' : 32 + digit;
}

static Value convert_uu(Value decode, Value args) {
  const char *names[] = {"backtick"};
  Value kw;
  int unpack = zx_truth(decode);
  size_t n = py_split_args(args, &kw), len;
  if (n != 1) {
    py_throw("TypeError", "expected one positional argument");
  }
  py_validate_keywords(kw, 0, names, unpack ? 0 : 1);
  int tick = !unpack && py_truth(py_arg(args, n, 1, kw, "backtick", zx_bool(0)));
  uint8_t *in = binary_input(zx_get(args, 0), &len, unpack);
  uint8_t out[63];
  size_t pos = 0;
  if (!unpack) {
    if (len > 45) {
      free(in);
      invalid("At most 45 bytes at once");
    }
    out[pos++] = uu_char(len, tick);
    for (size_t i = 0; i < len; i += 3) {
      unsigned group = in[i] << 16;
      if (i + 1 < len) {
        group |= in[i + 1] << 8;
      }
      if (i + 2 < len) {
        group |= in[i + 2];
      }
      for (int shift = 18; shift >= 0; shift -= 6) {
        out[pos++] = uu_char(group >> shift, tick);
      }
    }
    out[pos++] = '\n';
  } else {
    size_t count = ((len ? in[0] : 0) - 32) & 63;
    size_t i = 1;
    unsigned bits = 0, acc = 0;
    while (pos < count) {
      unsigned c = i < len ? in[i++] : 32;
      if (c == '\r' || c == '\n') {
        c = 32;
      }
      if (c < 32 || c > 96) {
        free(in);
        invalid("Illegal char");
      }
      acc = (acc << 6) | ((c - 32) & 63);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[pos++] = (acc >> bits) & 255;
      }
    }
    while (i < len) {
      unsigned c = in[i++];
      if (c != ' ' && c != '`' && c != '\r' && c != '\n') {
        free(in);
        invalid("Trailing garbage");
      }
    }
  }
  free(in);
  return py_make_bytes(out, pos);
}

/* Decode in place. A soft break that starts with CR consumes the rest of
 * that line, even when the CR and LF are separated by other bytes. */
static size_t decode_qp(uint8_t *data, size_t len, int header) {
  size_t pos = 0;
  for (size_t i = 0; i < len; i++) {
    unsigned c = data[i];
    if (c == '=') {
      if (i + 1 == len) {
        break;
      }
      unsigned next = data[i + 1];
      if (next == '\n' || next == '\r') {
        while (i < len && data[i] != '\n') {
          i++;
        }
        continue;
      }
      if (next == '=') {
        i++;
      } else if (i + 2 < len) {
        int hi = zx_hex_digit(next), lo = zx_hex_digit(data[i + 2]);
        if (hi >= 0 && lo >= 0) {
          c = 16 * hi + lo;
          i += 2;
        }
      }
    } else if (header && c == '_') {
      c = ' ';
    }
    data[pos++] = c;
  }
  return pos;
}

static void qp_escape(uint8_t *out, unsigned c) {
  const char *hex = "0123456789ABCDEF";
  out[0] = '=';
  out[1] = hex[c >> 4];
  out[2] = hex[c & 15];
}

static size_t encode_qp(const uint8_t *in, size_t len, uint8_t *out, int header,
                        int tabs, int text) {
  size_t pos = 0, column = 0;
  int crlf = 0;
  for (size_t i = 0; i < len; i++) {
    if (in[i] == '\n') {
      crlf = i > 0 && in[i - 1] == '\r';
      break;
    }
  }
  for (size_t i = 0; i < len; i++) {
    unsigned c = in[i], next = i + 1 < len ? in[i + 1] : 0;
    if (text && (c == '\n' || (c == '\r' && next == '\n'))) {
      if (c == '\r') {
        i++;
      }
      if (column && (out[pos - 1] == ' ' || out[pos - 1] == '\t')) {
        qp_escape(out + pos - 1, out[pos - 1]);
        pos += 2;
      }
      if (crlf) {
        out[pos++] = '\r';
      }
      out[pos++] = '\n';
      column = 0;
      continue;
    }
    int space = c == ' ' || c == '\t';
    int escape = c >= 127 || c == '=' || (header && c == '_') ||
                 (c == '.' && !column && (!next || next == '\r' || next == '\n')) ||
                 (space && (tabs || i + 1 == len)) ||
                 (!space && c < 32 && !(text && c == '\r'));
    if (escape ? column + 3 >= 76 : column + 1 >= 76 && i + 1 < len && next != '\n') {
      out[pos++] = '=';
      if (crlf) {
        out[pos++] = '\r';
      }
      out[pos++] = '\n';
      column = 0;
    }
    if (escape) {
      qp_escape(out + pos, c);
      pos += 3;
      column += 3;
    } else {
      out[pos++] = header && c == ' ' ? '_' : c;
      column++;
    }
  }
  return pos;
}

static Value convert_qp(Value decode, Value args) {
  const char *encoding[] = {"data", "quotetabs", "istext", "header"};
  const char *decoding[] = {"data", "header"};
  int unpack = zx_truth(decode);
  Value kw;
  size_t n = py_split_args(args, &kw), count = unpack ? 2 : 4, len;
  if (n > count) {
    py_throw("TypeError", "too many positional arguments");
  }
  py_validate_keywords(kw, n, unpack ? decoding : encoding, count);
  Value data = py_require_arg(args, n, 0, kw, "data");
  int tabs = !unpack && py_truth(py_arg(args, n, 1, kw, "quotetabs", zx_bool(0)));
  int text = !unpack && py_truth(py_arg(args, n, 2, kw, "istext", zx_bool(1)));
  int header = py_truth(py_arg(args, n, count - 1, kw, "header", zx_bool(0)));
  uint8_t *in = binary_input(data, &len, unpack);
  if (unpack) {
    size_t size = decode_qp(in, len, header);
    Value result = py_make_bytes(in, size);
    free(in);
    return result;
  }
  /* At most an escape and a soft CRLF break per input byte. */
  if (len > SIZE_MAX / 6) {
    free(in);
    py_throw("OverflowError", "quoted-printable output too large");
  }
  uint8_t *out = malloc(len ? len * 6 : 1);
  if (!out) {
    free(in);
    py_throw("MemoryError", "out of memory");
  }
  size_t size = encode_qp(in, len, out, header, tabs, text);
  free(in);
  Value result = py_make_bytes(out, size);
  free(out);
  return result;
}

/* CRC-CCITT uses a non-reflected 16-bit register. Keep the caller's initial
 * remainder so consecutive calls can checksum separate chunks of a file. */
static Value crc_hqx(Value context, Value args) {
  (void)context;
  Value kw;
  size_t n = py_split_args(args, &kw), len;
  if (n != 2 || (!py_absent(kw) && zx_length(zxv_keys(kw)))) {
    py_throw("TypeError", "expected two positional arguments");
  }
  Value seed = zx_get(args, 1);
  if (!py_absent(seed) && !py_absent(zx_get(seed, "__index__"))) {
    seed = zxv_method0(seed, "__index__");
  }
  Value integer = zxv_builtin(114);
  if (!zx_equal(zxv_typeof(seed), "bigint")) {
    if (!py_is_real(seed) || py_is_float(seed)) {
      py_throw_val("TypeError",
                   zx_join("'", py_type_name(seed),
                           "' object cannot be interpreted as an integer"));
    }
    seed = zx_call(integer, zx_number(seed));
  }
  Value low = zxv_integer_and(seed, zx_call(integer, 65535));
  unsigned crc = zx_number(zxv_digits(low, 10));
  uint8_t *in = binary_input(zx_get(args, 0), &len, 0);
  for (size_t i = 0; i < len; i++) {
    crc ^= in[i] << 8;
    for (int bit = 0; bit < 8; bit++) {
      crc = ((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0)) & 0xffff;
    }
  }
  free(in);
  return zxv_number(crc);
}

static void zx_module_init(void) {
  errors = zx_object();
  zxv_export("Error", define_error("Error", "ValueError"));
  zxv_export("Incomplete", define_error("Incomplete", "Exception"));
  zxv_export("b2a_base64", zxv_bind(convert64, zx_bool(0)));
  zxv_export("a2b_base64", zxv_bind(convert64, zx_bool(1)));
  zxv_export("a2b_uu", zxv_bind(convert_uu, zx_bool(1)));
  zxv_export("b2a_uu", zxv_bind(convert_uu, zx_bool(0)));
  zxv_export("a2b_qp", zxv_bind(convert_qp, zx_bool(1)));
  zxv_export("b2a_qp", zxv_bind(convert_qp, zx_bool(0)));
  zxv_export("crc_hqx", zxv_bind(crc_hqx, zx_undefined()));
  Value encode = zxv_bind(convert_hex, zx_bool(0));
  Value decode = zxv_bind(convert_hex, zx_bool(1));
  zxv_export("hexlify", encode);
  zxv_export("b2a_hex", encode);
  zxv_export("unhexlify", decode);
  zxv_export("a2b_hex", decode);
  zxv_export("crc32", zxv_import("ziran/python-compression/zlib.c", "crc32"));
}
