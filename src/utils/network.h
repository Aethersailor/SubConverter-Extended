#ifndef NETWORK_H_INCLUDED
#define NETWORK_H_INCLUDED

#include <string>

#include "string.h"

std::string getUrlArg(const std::string &url, const std::string &request);
bool isIPv4(const std::string &address);
bool isIPv6(const std::string &address);
std::string hostnameToIPAddr(const std::string &host);

// The offline generator has exclusive use of the process. Enable the guard
// before reading preferences and keep it active through worker shutdown.
namespace offline_generation
{
void enable() noexcept;
bool blockExternalAccess() noexcept;
bool blocked() noexcept;
}

inline bool isLink(const std::string &url)
{
    return startsWith(url, "https://") || startsWith(url, "http://") || startsWith(url, "data:");
}

#endif // NETWORK_H_INCLUDED
