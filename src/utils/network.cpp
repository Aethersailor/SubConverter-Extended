#include <atomic>
#include <string>
#include <vector>

#include "server/socket.h"
#include "network.h"
#include "string.h"
#include "regexp.h"

namespace offline_generation
{
namespace {
enum class Mode { Online, Offline, Blocked };
std::atomic<Mode> mode{Mode::Online};
}

void enable() noexcept
{
    mode.store(Mode::Offline);
}

bool blockExternalAccess() noexcept
{
    if(mode.load() == Mode::Online)
        return false;
    // Even a best-effort lookup or an ignored template callback must
    // prevent a partially generated file from replacing the old one.
    mode.store(Mode::Blocked);
    return true;
}

bool blocked() noexcept
{
    return mode.load() == Mode::Blocked;
}
}

std::string hostnameToIPAddr(const std::string &host)
{
    if(offline_generation::blockExternalAccess())
        return {};
    int retVal;
    std::string retAddr;
    char cAddr[128] = {};
    struct sockaddr_in *target;
    struct sockaddr_in6 *target6;
    struct addrinfo hint = {}, *retAddrInfo = nullptr, *cur;
    retVal = getaddrinfo(host.data(), NULL, &hint, &retAddrInfo);
    if(retVal != 0)
    {
        if(retAddrInfo)
            freeaddrinfo(retAddrInfo);
        return "";
    }

    for(cur = retAddrInfo; cur != NULL; cur = cur->ai_next)
    {
        if(cur->ai_family == AF_INET)
        {
            target = reinterpret_cast<struct sockaddr_in *>(cur->ai_addr);
            inet_ntop(AF_INET, &target->sin_addr, cAddr, sizeof(cAddr));
            break;
        }
        else if(cur->ai_family == AF_INET6)
        {
            target6 = reinterpret_cast<struct sockaddr_in6 *>(cur->ai_addr);
            inet_ntop(AF_INET6, &target6->sin6_addr, cAddr, sizeof(cAddr));
            break;
        }
    }
    retAddr.assign(cAddr);
    freeaddrinfo(retAddrInfo);
    return retAddr;
}

bool isIPv4(const std::string &address)
{
    return regMatch(address, "^(25[0-5]|2[0-4]\\d|[0-1]?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|[0-1]?\\d?\\d)){3}$");
}

bool isIPv6(const std::string &address)
{
    std::vector<std::string> regLists = {"^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$", "^((?:[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4})*)?)::((?:([0-9A-Fa-f]{1,4}:)*[0-9A-Fa-f]{1,4})?)$", "^(::(?:[0-9A-Fa-f]{1,4})(?::[0-9A-Fa-f]{1,4}){5})|((?:[0-9A-Fa-f]{1,4})(?::[0-9A-Fa-f]{1,4}){5}::)$"};
    for(unsigned int i = 0; i < regLists.size(); i++)
    {
        if(regMatch(address, regLists[i]))
            return true;
    }
    return false;
}
