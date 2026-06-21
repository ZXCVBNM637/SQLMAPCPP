#ifndef TARGETHANDLER_H
#define TARGETHANDLER_H
#include "Config.h"
#include <vector>
#include <string>

class TargetHandler
{
public:
    static std::vector<std::string> ParseBurpLog(const std::string& logPath);
    static std::vector<std::string> ParseBulkFile(const std::string& filePath);
    static bool LoadRequestFile(const std::string& reqFile, SqlmapConfig& cfg);
    static bool ParseConfigIni(const std::string& iniPath, SqlmapConfig& cfg);
    static std::vector<std::string> ParseGoogleDork(const std::string& dorkStr);
};

#endif