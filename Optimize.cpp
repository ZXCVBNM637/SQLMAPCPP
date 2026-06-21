#include "Optimize.h"
#include "Utils.h"

void Optimize::AdjustScanStrategy(SqlmapConfig& cfg, const std::string& baseResp)
{
    if (baseResp.size() < 200) cfg.testRisk = 2;
    if (baseResp.size() > 3000) cfg.testRisk = 1;
}

std::vector<std::string> Optimize::FilterInvalidPayload(SqlmapConfig& cfg, std::vector<std::string>& payloadList)
{
    std::vector<std::string> validList;
    for (auto& pay : payloadList)
    {
        if (pay.size() > 180 && cfg.testLevel < 3) continue;
        validList.push_back(pay);
    }
    return validList;
}

void Optimize::OptimizeConnPool(SqlmapConfig& cfg)
{
    if (cfg.threadCount > 5) cfg.threadCount = 5;
    cfg.keepAliveConn = true;
}

void Optimize::DynamicSpeedControl(SqlmapConfig& cfg, bool hasPayloadMatch)
{
    if (hasPayloadMatch)
        cfg.requestDelay = 0.3;
    else
        cfg.requestDelay = 0.1;
}