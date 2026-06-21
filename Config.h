#ifndef CONFIG_H
#define CONFIG_H
#include <string>
#include <vector>
#include <map>

enum HttpVersion
{
    HTTP_1_0,
    HTTP_1_1,
    HTTP_2
};

enum AuthType
{
    AUTH_NONE,
    AUTH_BASIC,
    AUTH_DIGEST,
    AUTH_BEARER
};

enum TorType
{
    TOR_HTTP,
    TOR_SOCKS4,
    TOR_SOCKS5
};

struct SqlmapConfig
{
    // 目标参数
    std::string url;
    std::string dbDirectConn;
    std::string burpLogFile;
    std::string bulkTargetFile;
    std::string requestFile;
    std::string googleDork;
    std::string configIniFile;

    // HTTP请求参数
    std::string userAgent;
    std::vector<std::string> extraHeaders;
    std::string httpMethod;
    std::string postData;
    char paramDelimiter;
    std::string cookie;
    char cookieDelimiter;
    std::string liveCookieFile;
    std::string loadCookieFile;
    bool dropSetCookie;
    HttpVersion httpVer;
    bool mobileAgent;
    bool randomAgent;
    std::string hostHeader;
    std::string referer;
    AuthType authType;
    std::string authCred;
    std::string authFile;
    std::vector<int> abortCode;
    std::vector<int> ignoreCode;
    bool ignoreProxy;
    bool ignoreRedirect;
    bool ignoreTimeout;
    std::string proxyAddr;
    std::string proxyCred;
    std::string proxyFile;
    int proxyRotateFreq;
    bool useTor;
    int torPort;
    TorType torType;
    bool checkTorStatus;
    double requestDelay;
    int requestTimeout;
    int retryTimes;
    std::string retryMatchRule;
    std::vector<std::string> randomParam;
    std::string safeTestUrl;
    std::string safePostData;
    std::string safeReqFile;
    int safeRequestFreq;
    bool skipUrlEncode;
    bool skipXmlEncode;
    std::string csrfParamName;
    std::string csrfFetchUrl;
    std::string csrfMethod;
    std::string csrfPostData;
    int csrfRetryCount;
    bool forceSSL;
    bool useChunked;
    bool hppPollution;
    std::string evalScript;

    // 性能优化参数
    bool enableAllOpt;
    bool predictResponse;
    bool keepAliveConn;
    bool emptyConnDetect;
    int threadCount;

    // 注入载荷参数
    std::vector<std::string> testParams;
    std::vector<std::string> skipParams;
    bool skipStaticParam;
    std::string excludeParamRegex;
    std::string paramFilterPos;
    std::string targetDbms;
    std::string dbmsCred;
    std::string targetOs;
    bool useBigIntPayload;
    bool useLogicPayload;
    bool useStrPayload;
    bool closeDataCast;
    bool closeEscapeCheck;
    std::string payloadPrefix;
    std::string payloadSuffix;
    std::vector<std::string> tamperList;

    // 漏洞检测参数
    int testLevel;
    int testRisk;
    std::string successMatchStr;
    std::string failMatchStr;
    std::string successMatchRegex;
    int successStatusCode;
    bool smartDetect;
    bool onlyTextCheck;
    bool onlyTitleCheck;

    // 注入技术参数
    std::string techFlag;
    int timeDelaySecond;
    bool disableStatCheck;
    int unionMaxColumn;
    char unionTestChar;
    std::string unionFromTable;
    std::string unionColValue;
    std::string dnsExfilDomain;
    std::string secondInjectUrl;
    std::string secondInjectReq;

    // 指纹识别参数
    bool runFingerPrint;

    // 枚举脱库参数
    bool dumpAllData;
    bool fetchDbBanner;
    bool fetchCurrentUser;
    bool fetchCurrentDb;
    bool fetchHostName;
    bool checkDbaPriv;
    bool enumDbUser;
    bool enumDbPassword;
    bool enumPrivilege;
    bool enumDbRole;
    bool enumAllDb;
    bool enumTable;
    bool enumColumn;
    bool enumSchema;
    bool countTableRows;
    bool dumpTableData;
    bool dumpAllTableData;
    bool searchDbContent;
    bool checkSqlComment;
    bool fetchRunningSql;
    std::string operateDb;
    std::string operateTable;
    std::string operateColumn;
    std::string excludeObj;
    std::string targetUser;
    bool excludeSystemDb;
    std::string pivotColumn;
    std::string dumpFilterCond;
    int dumpStartIndex;
    int dumpStopIndex;
    int firstFetchChar;
    int lastFetchChar;
    std::string customSql;
    bool openSqlShell;
    std::string sqlScriptFile;

    // 暴力破解参数
    bool bruteCommonTable;
    bool bruteCommonColumn;

    // IP伪造防封禁
    bool enableFakeIp;
    bool randomFakeIp;
    std::string fixedFakeIp;
    std::string ipPoolFilePath;
    std::vector<std::string> ipPoolData;
    int currentIpPos;
    bool useRawSocket;
    bool randomRequestGap;

    // 加密解密+字典破解
    bool autoDecodeEncData;
    bool enableHashDictCrack;
    std::string dictFilePath;
    std::vector<std::string> dictContent;

    // ASCII字符穷举爆破
    bool enableAsciiBrute;
    int bruteMaxCharLen;
    long bruteRunTimeout;

    // 自动参数探测配置
    bool autoDetectParam;
    std::vector<std::string> detectParams;
    std::string injectCloseChar;

    SqlmapConfig();
};

#endif