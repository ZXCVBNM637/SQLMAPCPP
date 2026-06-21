#include "TargetHandler.h"
#include "Utils.h"

std::vector<std::string> TargetHandler::ParseBurpLog(const std::string& logPath)
{
    std::vector<std::string> targets;
    std::string content = Utils::ReadFile(logPath);
    auto lines = Utils::SplitStr(content, '\n');
    for (auto& line : lines)
    {
        if (line.find("http://") != std::string::npos || line.find("https://") != std::string::npos)
        {
            size_t start = line.find("http");
            size_t end = line.find(" ", start);
            if (end == std::string::npos) end = line.size();
            targets.push_back(line.substr(start, end - start));
        }
    }
    return targets;
}

std::vector<std::string> TargetHandler::ParseBulkFile(const std::string& filePath)
{
    std::vector<std::string> targets;
    std::string content = Utils::ReadFile(filePath);
    auto lines = Utils::SplitStr(content, '\n');
    for (auto& line : lines)
    {
        if (!line.empty()) targets.push_back(line);
    }
    return targets;
}

bool TargetHandler::LoadRequestFile(const std::string& reqFile, SqlmapConfig& cfg)
{
    std::string content = Utils::ReadFile(reqFile);
    if (content.empty()) return false;
    if (content.find("POST") == 0)
    {
        cfg.httpMethod = "POST";
        size_t postDataPos = content.find("\r\n\r\n");
        if (postDataPos != std::string::npos)
            cfg.postData = content.substr(postDataPos + 4);
    }
    else
    {
        cfg.httpMethod = "GET";
    }
    return true;
}

bool TargetHandler::ParseConfigIni(const std::string& iniPath, SqlmapConfig& cfg)
{
    std::string content = Utils::ReadFile(iniPath);
    if (content.empty()) return false;
    auto lines = Utils::SplitStr(content, '\n');
    for (auto& line : lines)
    {
        if (line.find("url=") == 0) cfg.url = line.substr(4);
        if (line.find("level=") == 0) cfg.testLevel = atoi(line.substr(6).c_str());
        if (line.find("risk=") == 0) cfg.testRisk = atoi(line.substr(5).c_str());
    }
    return true;
}

std::vector<std::string> TargetHandler::ParseGoogleDork(const std::string& dorkStr)
{
    std::vector<std::string> res;
    res.push_back("https://google.com/search?q=" + Utils::UrlEncode(dorkStr));
    return res;
}