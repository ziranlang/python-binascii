#ifndef ZIRAN_PYTHON_BASE64_CODEC_H
#define ZIRAN_PYTHON_BASE64_CODEC_H

#include "../bytes/ziran_bytes.h"
#include "../python/py_common.h"
#include <zx.h>

static uint8_t *binary_input(Value data, size_t *length, int ascii) {
  if (ascii && zxv_is_string(data)) {
    for (size_t i = 0; i < (size_t)zx_length(data); i++) {
      if (zxv_char_code(data, i) > 127) {
        py_throw("ValueError", "string argument should contain only ASCII characters");
      }
    }
    return (uint8_t *)py_cstr(data, length);
  }
  data = py_contiguous_bytes(data);
  if (!py_is_bytes(data)) {
    py_throw("TypeError", "a bytes-like object is required");
  }
  return py_bytes_data(data, length);
}

static Value encode64(Value data, int urlsafe, int newline) {
  size_t len;
  uint8_t *in = binary_input(data, &len, 0);
  if (len > (SIZE_MAX - 1) / 4 * 3) {
    free(in);
    py_throw("OverflowError", "base64 output too large");
  }
  size_t out_len = ((len + 2) / 3) * 4 + newline;
  uint8_t *out = malloc(out_len ? out_len : 1);
  if (!out) {
    free(in);
    py_throw("MemoryError", "out of memory");
  }
  size_t pos = 0;
  for (size_t i = 0; i < len; i += 3) {
    unsigned n = len - i >= 3 ? 3 : (unsigned)(len - i);
    char chars[4] = {'=', '=', '=', '='};
    zx_base64url_encode_group(in[i], n > 1 ? in[i + 1] : 0, n > 2 ? in[i + 2] : 0, n,
                              chars);
    for (int j = 0; j < 4; j++) {
      char c = chars[j];
      out[pos++] = urlsafe ? c : c == '-' ? '+' : c == '_' ? '/' : c;
    }
  }
  if (newline) {
    out[pos++] = 10;
  }
  Value result = py_make_bytes(out, pos);
  free(in);
  free(out);
  return result;
}

/* Only alphabet characters contribute bits. In permissive mode padding
 * between data digits is ignored, so validate the final quantum at EOF. */
static Value decode64(Value data, int urlsafe, int strict, Value error_type) {
  size_t length;
  uint8_t *in = binary_input(data, &length, 1);
  uint8_t *out = malloc(length ? length : 1);
  if (!out) {
    free(in);
    py_throw("MemoryError", "out of memory");
  }
  unsigned acc = 0, bits = 0, byte = 0;
  size_t used = 0, digits = 0, pads = 0;
  Value error = zx_undefined();
  for (size_t i = 0; i < length; i++) {
    unsigned c = in[i];
    size_t part = digits % 4;
    if (c == '=') {
      pads++;
      if (strict && !digits) {
        error = zx("Leading padding not allowed");
        break;
      }
      if (strict && part == 1) {
        break;
      }
      if (strict && (!part || pads > 4 - part)) {
        error = zx("Excess padding not allowed");
        break;
      }
      continue;
    }
    int state = !urlsafe && (c == '-' || c == '_')
                    ? -1
                    : zx_base64url_decode_digit(c == '+'   ? '-'
                                                : c == '/' ? '_'
                                                           : c,
                                                &acc, &bits, &byte);
    if (state < 0) {
      if (strict) {
        error = zx("Only base64 data is allowed");
        break;
      }
      continue;
    }
    if (strict && pads) {
      error = pads + part == 4 ? zx("Excess data after padding")
                               : zx("Discontinuous padding not allowed");
      break;
    }
    pads = 0;
    digits++;
    if (state) {
      out[used++] = (uint8_t)byte;
    }
  }
  free(in);
  if (py_absent(error)) {
    if (digits % 4 == 1) {
      error = zx_join("Invalid base64-encoded string: number of data characters (",
                      py_digits(digits), ") cannot be 1 more than a multiple of 4");
    } else if (digits % 4 && pads < 4 - digits % 4) {
      error = zx("Incorrect padding");
    }
  }
  if (!py_absent(error)) {
    free(out);
    zxv_throw(zxv_call1(error_type, error));
  }
  Value result = py_make_bytes(out, used);
  free(out);
  return result;
}
#endif
