#include "share_uri.h"
#include "utils/base64/base64.h"
#include "utils/urlencode.h"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace subparser {

namespace {

int shareUriHexValue(unsigned char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

// Xray accepts unbracketed IPv6 and form-encoded fragments. The newer URI
// formats require brackets and keep a literal '+' in their fragment.
enum class UriSyntax { Xray, Modern };

bool splitAuthority(std::string_view authority, UriSyntax syntax,
                    std::string &host, std::string &port) {
    if (authority.empty())
        return false;
    if (authority.front() == '[') {
        const auto bracket = authority.find(']');
        if (bracket == std::string_view::npos || bracket == 1)
            return false;
        host = authority.substr(1, bracket - 1);
        authority.remove_prefix(bracket + 1);
    } else {
        const auto colon = authority.rfind(':');
        if (colon == 0 || (syntax == UriSyntax::Modern && authority.find(':') != colon))
            return false;
        host = authority.substr(0, colon);
        authority.remove_prefix(host.size());
    }
    if (authority.empty()) {
        port.clear();
        return true;
    }
    if (authority.front() != ':' || authority.size() == 1)
        return false;
    port = authority.substr(1);
    return true;
}

bool splitShareUri(std::string &uri, const std::string &scheme, UriSyntax syntax,
                   bool require_user, ParsedShareUri &parsed) {
    const std::string prefix = scheme + "://";
    if (!startsWith(uri, prefix))
        return false;
    uri.erase(0, prefix.size());

    if (syntax == UriSyntax::Xray) {
        extractRemark(uri, parsed.remark);
    } else if (const auto fragment = uri.find('#'); fragment != std::string::npos) {
        parsed.remark = decodeShareUriUserInfo(uri.substr(fragment + 1));
        uri.erase(fragment);
    }
    if (const auto query = uri.find('?'); query != std::string::npos) {
        parsed.query = uri.substr(query + 1);
        uri.erase(query);
    }
    if (!uri.empty() && uri.back() == '/')
        uri.pop_back();
    if (syntax == UriSyntax::Modern && uri.find('/') != std::string::npos)
        return false;

    const auto at = uri.rfind('@');
    std::string_view authority(uri);
    if (at != std::string::npos) {
        if (at == 0)
            return false;
        parsed.user = decodeShareUriUserInfo(uri.substr(0, at));
        authority.remove_prefix(at + 1);
    }
    return (!require_user || !parsed.user.empty()) &&
           splitAuthority(authority, syntax, parsed.host, parsed.port);
}

bool validUint16(const std::string &text, uint16_t &value) {
    if (text.empty() || text.size() > 5)
        return false;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

} // namespace

void extractRemark(std::string &link, std::string &remark) {
    string_size pos = link.rfind("#");
    if (pos != link.npos) {
        remark = urlDecode(link.substr(pos + 1));
        link.erase(pos);
    }

    pos = link.find("#");
    if (pos != link.npos) {
        link.erase(pos);
    }
}

// Userinfo follows RFC 3986 percent-encoding, not HTML form encoding. A
// literal '+' therefore remains '+'. Query values use the project's regular
// form-style URL decoder below, matching url.Values-based Xray generators.
std::string decodeShareUriUserInfo(const std::string &value) {
    std::string decoded;
    decoded.reserve(value.size());
    std::string_view input = value;
    while (!input.empty()) {
        unsigned char ch = static_cast<unsigned char>(input.front());
        input.remove_prefix(1);
        if (ch == '%' && input.size() >= 2) {
            const int high = shareUriHexValue(static_cast<unsigned char>(input[0]));
            const int low = shareUriHexValue(static_cast<unsigned char>(input[1]));
            if (high >= 0 && low >= 0) {
                ch = static_cast<unsigned char>((high << 4) | low);
                input.remove_prefix(2);
            }
        }
        if (ch != '\r' && ch != '\n')
            decoded.push_back(static_cast<char>(ch));
    }
    return decoded;
}

bool decodeStrictBase64(const std::string &encoded, std::string &decoded) {
    if (encoded.empty())
        return false;

    size_t padding_start = encoded.size();
    for (size_t i = 0; i < encoded.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(encoded[i]);
        if (ch == '=') {
            padding_start = std::min(padding_start, i);
            continue;
        }
        if (padding_start != encoded.size() ||
            !(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '+' || ch == '/'))
            return false;
    }
    const size_t padding = encoded.size() - padding_start;
    if (padding > 0) {
        const size_t expected_padding =
            padding_start % 4 == 2 ? 2 : (padding_start % 4 == 3 ? 1 : 0);
        if (encoded.size() % 4 != 0 || padding != expected_padding)
            return false;
    } else if (padding_start % 4 == 1) {
        return false;
    }

    std::string candidate = urlSafeBase64Decode(encoded);
    std::string normalized = encoded.substr(0, padding_start);
    normalized = replaceAllDistinct(replaceAllDistinct(normalized, "+", "-"), "/", "_");
    if (urlSafeBase64Encode(candidate) != normalized)
        return false;
    decoded = std::move(candidate);
    return true;
}

bool validSharePort(const std::string &port) {
    uint16_t value;
    return validUint16(port, value) && value != 0;
}

uint16_t parseUint16Option(const std::string &value, uint16_t fallback,
                           bool allow_seconds_suffix) {
    std::string normalized = trim(value);
    if (allow_seconds_suffix && normalized.size() > 1 && normalized.back() == 's')
        normalized.pop_back();
    uint16_t parsed;
    return validUint16(normalized, parsed) ? parsed : fallback;
}

bool parseShareAuthority(const std::string &authority, std::string &host,
                         std::string &port) {
    return splitAuthority(authority, UriSyntax::Modern, host, port) &&
           !hasLineBreak({host}) && validSharePort(port);
}

bool parseShareUri(std::string uri, const std::string &scheme, ParsedShareUri &parsed) {
    return splitShareUri(uri, scheme, UriSyntax::Xray, true, parsed) && validSharePort(parsed.port);
}

bool parseModernShareUri(std::string uri, const std::string &scheme,
                         bool require_user, const std::string &default_port,
                         ParsedShareUri &parsed, std::string *additional_ports) {
    if (!splitShareUri(uri, scheme, UriSyntax::Modern, require_user, parsed))
        return false;
    if (parsed.port.empty())
        parsed.port = default_port;

    if (!additional_ports)
        return validSharePort(parsed.port);

    const auto tokens = split(parsed.port, ",");
    uint16_t primary;
    std::string first_remaining;
    if (tokens.empty() || !validHysteria2PortToken(tokens.front(), primary, &first_remaining))
        return false;
    string_array remaining;
    if (!first_remaining.empty())
        remaining.emplace_back(std::move(first_remaining));
    for (size_t i = 1; i < tokens.size(); ++i) {
        uint16_t ignored;
        if (!validHysteria2PortToken(tokens[i], ignored))
            return false;
        remaining.emplace_back(tokens[i]);
    }
    parsed.port = std::to_string(primary);
    *additional_ports = join(remaining, ",");
    return true;
}

bool validHysteria2PortToken(const std::string &token, uint16_t &first_port,
                             std::string *remaining) {
    const size_t dash = token.find('-');
    if (dash == std::string::npos)
        return validUint16(token, first_port) && first_port != 0;
    const std::string end = token.substr(dash + 1);
    uint16_t last;
    if (!validUint16(token.substr(0, dash), first_port) || first_port == 0 ||
        !validUint16(end, last) || first_port > last)
        return false;
    if (remaining && first_port < last)
        *remaining = std::to_string(first_port + 1) + "-" + end;
    return true;
}

std::string decodedUrlArg(const std::string &query, const std::string &key) {
    return urlDecode(getUrlArg(query, key));
}

std::string decodedFirstUrlArg(const std::string &query,
                               std::initializer_list<const char *> keys) {
    for (const char *key : keys) {
        std::string value = decodedUrlArg(query, key);
        if (!value.empty())
            return value;
    }
    return {};
}

std::vector<std::string> splitAlpn(const std::string &alpn) {
    std::vector<std::string> result;
    for (std::string item : split(alpn, ",")) {
        item = trim(item);
        if (!item.empty())
            result.emplace_back(std::move(item));
    }
    return result;
}

std::vector<std::string> getUrlAlpnList(const std::string &query) {
    return splitAlpn(decodedUrlArg(query, "alpn"));
}

void readShareTlsOptions(const std::string &query, Proxy &node) {
    node.TLSStr = decodedUrlArg(query, "security");
    if (node.TLSStr.empty())
        node.TLSStr = "tls";
    node.PublicKey = decodedUrlArg(query, "pbk");
    node.ShortId = decodedUrlArg(query, "sid");
}

} // namespace subparser
