#ifndef BRUTECHARCRACK_H
#define BRUTECHARCRACK_H
#include <string>
#include <vector>
#include <chrono>
#include "CryptoUtil.h"

#define HASH_MD5     1
#define HASH_SHA1    2
#define HASH_SHA256  3

class BruteCharCrack
{
public:
    static std::vector<char> GetAsciiPrintableSet();
    static std::string BruteMd5(const std::string& targetHash, int maxLen, long timeoutSec);
    static std::string BruteSha1(const std::string& targetHash, int maxLen, long timeoutSec);
    static std::string BruteSha256(const std::string& targetHash, int maxLen, long timeoutSec);
    static std::string AutoBruteHash(const std::string& targetHash, int maxLen, long timeoutSec);

private:
    static bool GenerateCharCombine(int len, const std::vector<char>& charSet,
        std::string& currentStr, int pos,
        const std::string& targetHash,
        std::string& resultPlain,
        int hashType,
        std::chrono::system_clock::time_point startTime,
        long timeoutSec);
};

#endif