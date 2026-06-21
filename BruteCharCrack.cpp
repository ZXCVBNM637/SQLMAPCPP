#include "BruteCharCrack.h"
#include "Log.h"

std::vector<char> BruteCharCrack::GetAsciiPrintableSet()
{
    std::vector<char> charSet;
    for (int i = 32; i <= 126; ++i)
    {
        charSet.push_back(static_cast<char>(i));
    }
    return charSet;
}

bool BruteCharCrack::GenerateCharCombine(int len, const std::vector<char>& charSet,
    std::string& currentStr, int pos,
    const std::string& targetHash,
    std::string& resultPlain,
    int hashType,
    std::chrono::system_clock::time_point startTime,
    long timeoutSec)
{
    auto now = std::chrono::system_clock::now();
    long long runSec = std::chrono::duration_cast<std::chrono::seconds>(now - startTime).count();
    if (runSec >= timeoutSec)
    {
        Log::PrintConsole(LOG_WARN, "当前轮次穷举已超时，终止遍历");
        return true;
    }

    if (pos == len)
    {
        std::string calcHash;
        if (hashType == HASH_MD5)
            calcHash = CryptoUtil::Md5Hash(currentStr);
        else if (hashType == HASH_SHA1)
            calcHash = CryptoUtil::Sha1Hash(currentStr);
        else if (hashType == HASH_SHA256)
            calcHash = CryptoUtil::Sha256Hash(currentStr);

        if (calcHash == targetHash)
        {
            resultPlain = currentStr;
            Log::PrintConsole(LOG_SUCCESS, "字符穷举成功：" + currentStr);
            return true;
        }
        return false;
    }

    for (char c : charSet)
    {
        currentStr[pos] = c;
        if (GenerateCharCombine(len, charSet, currentStr, pos + 1, targetHash, resultPlain, hashType, startTime, timeoutSec))
        {
            return true;
        }
    }
    return false;
}

std::string BruteCharCrack::BruteMd5(const std::string& targetHash, int maxLen, long timeoutSec)
{
    std::vector<char> charSet = GetAsciiPrintableSet();
    auto startTime = std::chrono::system_clock::now();
    std::string plainResult;

    for (int strLen = 1; strLen <= maxLen; ++strLen)
    {
        Log::PrintConsole(LOG_INFO, "MD5穷举，当前字符长度：" + std::to_string(strLen));
        std::string currentStr(strLen, '\0');
        bool findFlag = GenerateCharCombine(strLen, charSet, currentStr, 0, targetHash, plainResult, HASH_MD5, startTime, timeoutSec);
        if (findFlag && !plainResult.empty())
            return plainResult;
    }
    Log::PrintConsole(LOG_WARN, "达到最大长度，MD5穷举无结果");
    return "";
}

std::string BruteCharCrack::BruteSha1(const std::string& targetHash, int maxLen, long timeoutSec)
{
    std::vector<char> charSet = GetAsciiPrintableSet();
    auto startTime = std::chrono::system_clock::now();
    std::string plainResult;

    for (int strLen = 1; strLen <= maxLen; ++strLen)
    {
        Log::PrintConsole(LOG_INFO, "SHA1穷举，当前字符长度：" + std::to_string(strLen));
        std::string currentStr(strLen, '\0');
        bool findFlag = GenerateCharCombine(strLen, charSet, currentStr, 0, targetHash, plainResult, HASH_SHA1, startTime, timeoutSec);
        if (findFlag && !plainResult.empty())
            return plainResult;
    }
    Log::PrintConsole(LOG_WARN, "达到最大长度，SHA1穷举无结果");
    return "";
}

std::string BruteCharCrack::BruteSha256(const std::string& targetHash, int maxLen, long timeoutSec)
{
    std::vector<char> charSet = GetAsciiPrintableSet();
    auto startTime = std::chrono::system_clock::now();
    std::string plainResult;

    for (int strLen = 1; strLen <= maxLen; ++strLen)
    {
        Log::PrintConsole(LOG_INFO, "SHA256穷举，当前字符长度：" + std::to_string(strLen));
        std::string currentStr(strLen, '\0');
        bool findFlag = GenerateCharCombine(strLen, charSet, currentStr, 0, targetHash, plainResult, HASH_SHA256, startTime, timeoutSec);
        if (findFlag && !plainResult.empty())
            return plainResult;
    }
    Log::PrintConsole(LOG_WARN, "达到最大长度，SHA256穷举无结果");
    return "";
}

std::string BruteCharCrack::AutoBruteHash(const std::string& targetHash, int maxLen, long timeoutSec)
{
    if (CryptoUtil::IsMd5Hash(targetHash))
        return BruteMd5(targetHash, maxLen, timeoutSec);
    if (CryptoUtil::IsSha1Hash(targetHash))
        return BruteSha1(targetHash, maxLen, timeoutSec);
    if (CryptoUtil::IsSha256Hash(targetHash))
        return BruteSha256(targetHash, maxLen, timeoutSec);
    return "";
}