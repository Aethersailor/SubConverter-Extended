#pragma once

#include "subparser_internal.h"
#include "utils/rapidjson_extra.h"

namespace subparser {

bool parseJsonConfig(const rapidjson::Value &json, const std::string &content,
                     std::vector<Proxy> &nodes);
bool parseSingbox(const rapidjson::Value &json, std::vector<Proxy> &nodes, bool surge_vless);

} // namespace subparser
