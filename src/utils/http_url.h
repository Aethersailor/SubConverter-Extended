#ifndef SUBCONVERTER_HTTP_URL_H
#define SUBCONVERTER_HTTP_URL_H

#include <string>
#include <curl/curl.h>

struct HttpUrlTarget
{
    bool valid = false;
    std::string host;
    bool https = false;
    unsigned port = 0;
};

CURLcode initializeFetchCurl();
bool hasUrlControlCharacter(const std::string &value);
HttpUrlTarget parseHttpUrlTarget(const std::string &url);
bool isValidHttpUrl(const std::string &url);

#endif
