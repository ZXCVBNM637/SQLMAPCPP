#ifndef DETECTION_H
#define DETECTION_H
#include "Config.h"
#include <string>

class Detection
{
public:
    static bool CheckInjectVuln(std::string originResp, std::string injectResp, const SqlmapConfig& cfg);
    static void FilterUselessContent(std::string& content);
    static void AdjustPayloadByLevelRisk(SqlmapConfig& cfg);
};

#endif