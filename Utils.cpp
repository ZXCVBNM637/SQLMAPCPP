#include "Utils.h"
#include <fstream>
#include <random>
#include <windows.h>
#include <cctype>

std::string Utils::ReadFile(const std::string& filePath)
{
    std::ifstream ifs(filePath);
    if (!ifs.is_open()) return "";
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    ifs.close();
    return content;
}

bool Utils::WriteFile(const std::string& filePath, const std::string& content)
{
    std::ofstream ofs(filePath);
    if (!ofs.is_open()) return false;
    ofs << content;
    ofs.close();
    return true;
}

std::vector<std::string> Utils::SplitStr(const std::string& str, char delim)
{
    std::vector<std::string> res;
    std::string temp;
    for (char c : str)
    {
        if (c == delim)
        {
            if (!temp.empty()) res.push_back(temp);
            temp.clear();
        }
        else temp += c;
    }
    if (!temp.empty()) res.push_back(temp);
    return res;
}

std::string Utils::GetRandomUserAgent()
{
    std::vector<std::string> uaList = {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15",
        "Mozilla/5.0 (Linux; Android 14) Mobile Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1.15"
    };
    std::mt19937 rng((unsigned int)time(nullptr));
    std::uniform_int_distribution<int> randIdx(0, (int)uaList.size() - 1);
    return uaList[randIdx(rng)];
}

std::string Utils::UrlEncode(const std::string& str)
{
    std::string res;
    char hex[3];
    for (unsigned char c : str)
    {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')
            res += c;
        else
        {
            sprintf_s(hex, "%02X", c);
            res += '%';
            res += hex;
        }
    }
    return res;
}

std::string Utils::UrlDecode(const std::string& str)
{
    std::string res;
    for (size_t i = 0; i < str.size(); ++i)
    {
        if (str[i] == '%' && i + 2 < str.size())
        {
            char temp[3] = { str[i + 1], str[i + 2], 0 };
            res += (char)strtol(temp, nullptr, 16);
            i += 2;
        }
        else res += str[i];
    }
    return res;
}

void Utils::SleepSecond(double sec)
{
    Sleep((DWORD)(sec * 1000));
}

bool Utils::FileIsExist(const std::string& path)
{
    std::ifstream f(path);
    return f.good();
}

std::string Utils::GenRandomIPv4()
{
    std::mt19937 rng((unsigned int)time(nullptr));
    std::uniform_int_distribution<int> seg(1, 254);
    return std::to_string(seg(rng)) + "." +
        std::to_string(seg(rng)) + "." +
        std::to_string(seg(rng)) + "." +
        std::to_string(seg(rng));
}

std::vector<std::string> Utils::LoadIpPool(const std::string& filePath)
{
    std::vector<std::string> pool;
    if (!FileIsExist(filePath)) return pool;
    std::string content = ReadFile(filePath);
    auto lines = SplitStr(content, '\n');
    for (auto& line : lines)
    {
        if (line.size() >= 7 && line.size() <= 15)
            pool.push_back(line);
    }
    return pool;
}

void Utils::RandomSleep(double minSec, double maxSec)
{
    std::mt19937 rng((unsigned int)time(nullptr));
    std::uniform_real_distribution<double> randTime(minSec, maxSec);
    Sleep((DWORD)(randTime(rng) * 1000));
}