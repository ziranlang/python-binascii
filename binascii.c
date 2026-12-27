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

static void zx_module_init(void) {
  errors = zx_object();
  zxv_export("Error", define_error("Error", "ValueError"));
  zxv_export("Incomplete", define_error("Incomplete", "Exception"));
  zxv_export("b2a_base64", zxv_bind(convert64, zx_bool(0)));
  zxv_export("a2b_base64", zxv_bind(convert64, zx_bool(1)));
  Value encode = zxv_bind(convert_hex, zx_bool(0));
  Value decode = zxv_bind(convert_hex, zx_bool(1));
  zxv_export("hexlify", encode);
  zxv_export("b2a_hex", encode);
  zxv_export("unhexlify", decode);
  zxv_export("a2b_hex", decode);
  zxv_export("crc32", zxv_import("ziran/python-compression/zlib.c", "crc32"));
}
