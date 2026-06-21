#pragma warning(disable:4996)
#include "CryptoUtil.h"
#include <vector>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <cctype>
#include <cstring>

static const char* base64Table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string CryptoUtil::Base64Encode(const std::string& data)
{
    std::string result;
    unsigned char temp[4] = { 0 };
    unsigned char input[3] = { 0 };
    int i = 0;
    for (size_t idx = 0; idx < data.size();)
    {
        input[i++] = data[idx++];
        if (i == 3 || idx == data.size())
        {
            memset(temp, 0, sizeof(temp));
            if (i == 3)
            {
                temp[0] = (input[0] & 0xfc) >> 2;
                temp[1] = ((input[0] & 0x03) << 4) + ((input[1] & 0xf0) >> 4);
                temp[2] = ((input[1] & 0x0f) << 2) + ((input[2] & 0xc0) >> 6);
                temp[3] = input[2] & 0x3f;
            }
            else if (i == 2)
            {
                temp[0] = (input[0] & 0xfc) >> 2;
                temp[1] = ((input[0] & 0x03) << 4) + ((input[1] & 0xf0) >> 4);
                temp[2] = (input[1] & 0x0f) << 2;
                temp[3] = 64;
            }
            else if (i == 1)
            {
                temp[0] = (input[0] & 0xfc) >> 2;
                temp[1] = (input[0] & 0x03) << 4;
                temp[2] = 64;
                temp[3] = 64;
            }
            for (int j = 0; j < 4; j++)
                result += temp[j] == 64 ? '=' : base64Table[temp[j]];
            i = 0;
            memset(input, 0, sizeof(input));
        }
    }
    return result;
}

std::string CryptoUtil::Base64Decode(const std::string& data)
{
    std::string result;
    std::vector<unsigned char> decodeBuf;
    for (char c : data)
    {
        if (c == '=') break;
        const char* pos = strchr(base64Table, c);
        if (!pos) continue;
        decodeBuf.push_back((unsigned char)(pos - base64Table));
    }
    for (size_t i = 0; i + 3 < decodeBuf.size(); i += 4)
    {
        unsigned char out[3] = { 0 };
        out[0] = (decodeBuf[i] << 2) | ((decodeBuf[i + 1] & 0x30) >> 4);
        out[1] = ((decodeBuf[i + 1] & 0x0f) << 4) | ((decodeBuf[i + 2] & 0x3c) >> 2);
        out[2] = ((decodeBuf[i + 2] & 0x03) << 6) | decodeBuf[i + 3];
        result += out[0];
        if (decodeBuf[i + 2] != 63) result += out[1];
        if (decodeBuf[i + 3] != 63) result += out[2];
    }
    return result;
}

std::string CryptoUtil::Md5Hash(const std::string& data)
{
    unsigned char md[MD5_DIGEST_LENGTH];
    MD5((unsigned char*)data.c_str(), data.size(), md);
    char res[33] = { 0 };
    for (int i = 0; i < MD5_DIGEST_LENGTH; i++)
        sprintf_s(res + i * 2, 3, "%02x", md[i]);
    return std::string(res);
}

std::string CryptoUtil::Sha1Hash(const std::string& data)
{
    unsigned char sha[SHA_DIGEST_LENGTH];
    SHA1((unsigned char*)data.c_str(), data.size(), sha);
    char res[41] = { 0 };
    for (int i = 0; i < SHA_DIGEST_LENGTH; i++)
        sprintf_s(res + i * 2, 3, "%02x", sha[i]);
    return std::string(res);
}

std::string CryptoUtil::Sha256Hash(const std::string& data)
{
    unsigned char sha[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char*)data.c_str(), data.size(), sha);
    char res[65] = { 0 };
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        sprintf_s(res + i * 2, 3, "%02x", sha[i]);
    return std::string(res);
}

std::string CryptoUtil::Sha512Hash(const std::string& data)
{
    unsigned char sha[SHA512_DIGEST_LENGTH];
    SHA512((unsigned char*)data.c_str(), data.size(), sha);
    char res[129] = { 0 };
    for (int i = 0; i < SHA512_DIGEST_LENGTH; i++)
        sprintf_s(res + i * 2, 3, "%02x", sha[i]);
    return std::string(res);
}

std::string CryptoUtil::HexEncode(const std::string& data)
{
    std::string res;
    char buf[3];
    for (unsigned char c : data)
    {
        sprintf_s(buf, 3 , "%02x", c);
        res += buf;
    }
    return res;
}

std::string CryptoUtil::HexDecode(const std::string& data)
{
    std::string res;
    for (size_t i = 0; i + 1 < data.size(); i += 2)
    {
        char temp[3] = { data[i], data[i + 1], 0 };
        res += (char)strtol(temp, nullptr, 16);
    }
    return res;
}

bool CryptoUtil::IsMd5Hash(const std::string& str)
{
    if (str.size() != 32) return false;
    for (char c : str) if (!isxdigit(c)) return false;
    return true;
}

bool CryptoUtil::IsSha1Hash(const std::string& str)
{
    if (str.size() != 40) return false;
    for (char c : str) if (!isxdigit(c)) return false;
    return true;
}

bool CryptoUtil::IsSha256Hash(const std::string& str)
{
    if (str.size() != 64) return false;
    for (char c : str) if (!isxdigit(c)) return false;
    return true;
}

bool CryptoUtil::IsBase64Str(const std::string& str)
{
    if (str.empty() || str.size() % 4 != 0) return false;
    for (char c : str)
    {
        if (!isalnum(c) && c != '+' && c != '/' && c != '=')
            return false;
    }
    return true;
}

std::string CryptoUtil::AutoDecode(const std::string& cipherText)
{
    if (IsBase64Str(cipherText))
    {
        std::string dec = Base64Decode(cipherText);
        if (!dec.empty()) return "[Base64]:" + dec;
    }
    if (cipherText.size() % 2 == 0)
    {
        std::string dec = HexDecode(cipherText);
        if (!dec.empty()) return "[Hex]:" + dec;
    }
    return cipherText;
}