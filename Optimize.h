#ifndef OPTIMIZE_H
#define OPTIMIZE_H
#include "Config.h"
#include <vector>
#include <string>

class Optimize
{
public:
    static void AdjustScanStrategy(SqlmapConfig& cfg, const std::string& baseResp);
    static std::vector<std::string> FilterInvalidPayload(SqlmapConfig& cfg, std::vector<std::string>& payloadList);
    static void OptimizeConnPool(SqlmapConfig& cfg);
    static void DynamicSpeedControl(SqlmapConfig& cfg, bool hasPayloadMatch);
};

#endif