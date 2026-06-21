#ifndef PARAMDETECT_H
#define PARAMDETECT_H
#include "Config.h"
#include <vector>
#include <string>

class ParamDetect
{
public:
    static std::vector<std::string> ExtractGetParam(const std::string& url);
    static std::vector<std::string> ExtractPostParam(const std::string& postData);
    static std::vector<std::string> ExtractCookieParam(const std::string& cookieStr);
    static std::vector<std::string> ExtractHttpHeaderParam();
    static std::string DetectCloseChar(const SqlmapConfig& cfg, const std::string& param);
    static void FullParamDetect(SqlmapConfig& cfg);
    static std::string ReplaceParamPayload(std::string originData, const std::string& param, const std::string& payload);
    static std::string ReplaceHeaderPayload(std::string headerKey, const std::string& payload);
    static bool IsHeaderParam(const std::string& param);
};

#endif