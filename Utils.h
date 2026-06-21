#ifndef UTILS_H
#define UTILS_H
#include <string>
#include <vector>
#include <ctime>
#include <random>
class Utils
{
public:
    static std::string ReadFile(const std::string& filePath);
    static bool WriteFile(const std::string& filePath, const std::string& content);
    static std::vector<std::string> SplitStr(const std::string& str, char delim);
    static std::string GetRandomUserAgent();
    static std::string UrlEncode(const std::string& str);
    static std::string UrlDecode(const std::string& str);
    static void SleepSecond(double sec);
    static bool FileIsExist(const std::string& path);
    static std::string GenRandomIPv4();
    static std::vector<std::string> LoadIpPool(const std::string& filePath);
    static void RandomSleep(double minSec, double maxSec);
};

#endif