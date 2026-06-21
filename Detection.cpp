#include "Detection.h"
#include <regex>
#include <algorithm>

void Detection::FilterUselessContent(std::string& content)
{
    content = std::regex_replace(content, std::regex("[0-9a-fA-F]{32}"), "[HASH]");
    content = std::regex_replace(content, std::regex("\\d{10,}"), "[NUM]");
}

bool Detection::CheckInjectVuln(std::string originResp, std::string injectResp, const SqlmapConfig& cfg)
{
    FilterUselessContent(originResp);
    FilterUselessContent(injectResp);

    if (!cfg.successMatchStr.empty() && injectResp.find(cfg.successMatchStr) != std::string::npos)
        return true;
    if (!cfg.failMatchStr.empty() && injectResp.find(cfg.failMatchStr) != std::string::npos)
        return false;
    if (!cfg.successMatchRegex.empty())
    {
        std::regex reg(cfg.successMatchRegex);
        if (std::regex_search(injectResp, reg)) return true;
    }
    if (std::abs((int)originResp.size() - (int)injectResp.size()) > 30)
        return true;
    return false;
}

void Detection::AdjustPayloadByLevelRisk(SqlmapConfig& cfg)
{
    if (cfg.testLevel >= 3) cfg.skipStaticParam = false;
    if (cfg.testRisk >= 2) cfg.useLogicPayload = true;
}