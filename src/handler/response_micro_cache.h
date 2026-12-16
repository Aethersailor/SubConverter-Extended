#ifndef SUBCONVERTER_RESPONSE_MICRO_CACHE_H
#define SUBCONVERTER_RESPONSE_MICRO_CACHE_H

#include <memory>

namespace subscription {

struct ConversionOutput;
struct PreparedSubRequest;
using SharedConversion = std::shared_ptr<const ConversionOutput>;

SharedConversion findCachedResponse(const PreparedSubRequest &prepared);
void cacheResponse(const PreparedSubRequest &prepared,
                   const SharedConversion &result);

} // namespace subscription

#endif
