#include "DictCrack.h"
#include "Utils.h"
#include "Log.h"

std::vector<std::string> DictCrack::LoadDictFile(const std::string& dictPath)
{
    std::vector<std::string> dict;
    if (!Utils::FileIsExist(dictPath))
    {
        Log::PrintConsole(LOG_WARN, "字典文件不存在:" + dictPath);
        return dict;
    }
    std::string content = Utils::ReadFile(dictPath);
    dict = Utils::SplitStr(content, '\n');
    Log::PrintConsole(LOG_INFO, "加载字典完成，词条总数:" + std::to_string(dict.size()));
    return dict;
}

std::string DictCrack::CrackMd5(const std::string& hashVal, const std::vector<std::string>& dictList)
{
    for (auto& word : dictList)
    {
        if (CryptoUtil::Md5Hash(word) == hashVal)
            return word;
    }
    return "";
}

std::string DictCrack::CrackSha1(const std::string& hashVal, const std::vector<std::string>& dictList)
{
    for (auto& word : dictList)
    {
        if (CryptoUtil::Sha1Hash(word) == hashVal)
            return word;
    }
    return "";
}

std::string DictCrack::CrackSha256(const std::string& hashVal, const std::vector<std::string>& dictList)
{
    for (auto& word : dictList)
    {
        if (CryptoUtil::Sha256Hash(word) == hashVal)
            return word;
    }
    return "";
}

std::string DictCrack::AutoCrackHash(const std::string& hashVal, const std::vector<std::string>& dictList)
{
    if (CryptoUtil::IsMd5Hash(hashVal))
        return CrackMd5(hashVal, dictList);
    if (CryptoUtil::IsSha1Hash(hashVal))
        return CrackSha1(hashVal, dictList);
    if (CryptoUtil::IsSha256Hash(hashVal))
        return CrackSha256(hashVal, dictList);
    return "";
}