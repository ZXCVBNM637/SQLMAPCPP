#ifndef DICTCRACK_H
#define DICTCRACK_H
#include <string>
#include <vector>
#include "CryptoUtil.h"

class DictCrack
{
public:
    static std::vector<std::string> LoadDictFile(const std::string& dictPath);
    static std::string CrackMd5(const std::string& hashVal, const std::vector<std::string>& dictList);
    static std::string CrackSha1(const std::string& hashVal, const std::vector<std::string>& dictList);
    static std::string CrackSha256(const std::string& hashVal, const std::vector<std::string>& dictList);
    static std::string AutoCrackHash(const std::string& hashVal, const std::vector<std::string>& dictList);
};

#endif