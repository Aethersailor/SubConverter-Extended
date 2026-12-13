#pragma once

#include "subparser_internal.h"

namespace subparser {

struct ParsedShareUri {
    std::string user;
    std::string host;
    std::string port;
    std::string query;
    std::string remark;
};

void extractRemark(std::string &link, std::string &remark);
std::string decodeShareUriUserInfo(const std::string &value);
bool decodeStrictBase64(const std::string &encoded, std::string &decoded);
bool parseShareAuthority(const std::string &authority, std::string &host, std::string &port);
bool parseShareUri(std::string uri, const std::string &scheme, ParsedShareUri &parsed);
bool parseModernShareUri(std::string uri, const std::string &scheme, bool require_user,
                         const std::string &default_port, ParsedShareUri &parsed,
                         std::string *additional_ports = nullptr);

std::string decodedUrlArg(const std::string &query, const std::string &key);
std::string decodedFirstUrlArg(const std::string &query, std::initializer_list<const char *> keys);
std::vector<std::string> splitAlpn(const std::string &alpn);
std::vector<std::string> getUrlAlpnList(const std::string &query);
void readShareTlsOptions(const std::string &query, Proxy &node);

} // namespace subparser
