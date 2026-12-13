#include "urlencode.h"

#include <string_view>

namespace {

void appendEncoded(std::string &out, std::string_view input) {
  static constexpr char hex[] = "0123456789ABCDEF";
  for (const unsigned char c : input) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
        c == '~') {
      out += c;
    } else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
}

int fromHex(unsigned char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

} // namespace

std::string urlEncode(const std::string &str) {
  std::string out;
  out.reserve(str.size());
  appendEncoded(out, str);
  return out;
}

std::string urlDecode(const std::string &str) {
  std::string out;
  out.reserve(str.size());
  for (size_t i = 0; i < str.size(); ++i) {
    char c = str[i];
    if (c == '+') {
      c = ' ';
    } else if (c == '%' && i + 2 < str.size()) {
      const int high = fromHex(str[i + 1]);
      const int low = fromHex(str[i + 2]);
      if (high >= 0 && low >= 0) {
        c = static_cast<char>((high << 4) | low);
        i += 2;
      }
    }
    // This decoder historically strips both raw and escaped line breaks.
    if (c != '\r' && c != '\n')
      out += c;
  }
  return out;
}

std::string joinArguments(const string_multimap &args) {
  std::string query;
  for (const auto &[name, value] : args) {
    if (!query.empty())
      query += '&';
    appendEncoded(query, name);
    query += '=';
    appendEncoded(query, value);
  }
  return query;
}
