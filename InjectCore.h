#ifndef INJECTCORE_H
#define INJECTCORE_H
#include "Config.h"
#include "FingerPrint.h"
#include <vector>
#include <string>

enum PayloadType
{
    PAY_CLOSE_TEST,
    PAY_BOOL_BLIND,
    PAY_TIME_BLIND,
    PAY_ERROR_INJECT,
    PAY_UNION_INJECT,
    PAY_STACK_INJECT,
    PAY_WAF_BYPASS
};

enum TamperType
{
    TAMPER_SPACE2COMMENT,
    TAMPER_SPACE2HASH,
    TAMPER_SPACE2TAB,
    TAMPER_SPACE2NEWLINE,
    TAMPER_SPACE2PLUS,
    TAMPER_LOWERCASE,
    TAMPER_UPPERCASE,
    TAMPER_RANDOMCASE,
    TAMPER_URLENCODE,
    TAMPER_DOUBLEURLENCODE,
    TAMPER_HEXENCODE,
    TAMPER_BASE64ENCODE,
    TAMPER_INLINECOMMENT,
    TAMPER_MULTICOMMENT,
    TAMPER_KEYWORDSPLIT,
    TAMPER_RANDOMPADDING,
    TAMPER_APOSTROPHEMASK,
    TAMPER_NULLENCODEQUOTE,
    TAMPER_BETWEENAND,
    TAMPER_GREATERREPLACE,
    TAMPER_NEWLINEBREAK,
    TAMPER_MYSQLSPLIT,
    TAMPER_HPP,
    TAMPER_ORDINAL,
    TAMPER_SPACEOBFUSCATE,
    TAMPER_JUNK_SQL_FILL,
    TAMPER_TIME_DEFORM
};

class InjectCore
{
public:
    static std::vector<std::string> GenFullPayloads(const SqlmapConfig& cfg, DBType dbType, const std::string& closeChar);
    static std::string GenBinaryBoolPayload(const std::string& sql, int pos, unsigned char midVal, bool isGreater, DBType dbType, const std::string& closeChar);
    static std::string WrapPayload(const std::string& payload, const SqlmapConfig& cfg, const std::string& closeChar);
    static std::string TamperEncodePayload(std::string payload, const SqlmapConfig& cfg);

private:
    static std::string TamperSpace2Comment(std::string pay);
    static std::string TamperSpace2Hash(std::string pay);
    static std::string TamperSpace2Tab(std::string pay);
    static std::string TamperSpace2Newline(std::string pay);
    static std::string TamperSpace2Plus(std::string pay);
    static std::string TamperLowerCase(std::string pay);
    static std::string TamperUpperCase(std::string pay);
    static std::string TamperRandomCase(std::string pay);
    static std::string TamperUrlEncode(std::string pay);
    static std::string TamperDoubleUrlEncode(std::string pay);
    static std::string TamperHexEncode(std::string pay);
    static std::string TamperBase64Encode(std::string pay);
    static std::string TamperInlineComment(std::string pay);
    static std::string TamperMultiComment(std::string pay);
    static std::string TamperKeywordSplit(std::string pay);
    static std::string TamperRandomPadding(std::string pay);
    static std::string TamperApostropheMask(std::string pay);
    static std::string TamperNullEncodeQuote(std::string pay);
    static std::string TamperBetweenAnd(std::string pay);
    static std::string TamperGreaterReplace(std::string pay);
    static std::string TamperNewlineBreak(std::string pay);
    static std::string TamperMysqlSplit(std::string pay);
    static std::string TamperHppObfuscate(std::string pay);
    static std::string TamperOrdinalObfuscate(std::string pay);
    static std::string TamperSpaceObfuscate(std::string pay);
    static std::string TamperJunkSqlFill(std::string pay);
    static std::string TamperTimeDeform(std::string pay);
    static TamperType StrToTamperType(const std::string& tamperName);
};

#endif