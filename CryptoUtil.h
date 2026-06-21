#ifndef CRYPTOUTIL_H
#define CRYPTOUTIL_H
#include <string>

class CryptoUtil
{
public:
    static std::string Base64Encode(const std::string& data);
    static std::string Base64Decode(const std::string& data);
    static std::string Md5Hash(const std::string& data);
    static std::string Sha1Hash(const std::string& data);
    static std::string Sha256Hash(const std::string& data);
    static std::string Sha512Hash(const std::string& data);
    static std::string HexEncode(const std::string& data);
    static std::string HexDecode(const std::string& data);
    static std::string AutoDecode(const std::string& cipherText);
    static bool IsMd5Hash(const std::string& str);
    static bool IsSha1Hash(const std::string& str);
    static bool IsSha256Hash(const std::string& str);
    static bool IsBase64Str(const std::string& str);
};

#endif