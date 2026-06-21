#include "ArgParser.h"
#include "Utils.h"
#include "DictCrack.h"
#include <cstring>
#include <string>

bool ArgParser::ParseArgs(int argc, char* argv[], SqlmapConfig& cfg)
{
    for (int i = 1; i < argc; ++i)
    {
        char* arg = argv[i];
        char valBuff[1024] = { 0 };
        if (arg[0] == '-' && arg[1] != '-')
        {
            if (i + 1 < argc && argv[i + 1][0] != '-')
                strcpy_s(valBuff, argv[++i]);
            ParseShortArg(arg, valBuff, cfg);
        }
        else if (arg[0] == '-' && arg[1] == '-')
        {
            if (i + 1 < argc && argv[i + 1][0] != '-')
                strcpy_s(valBuff, argv[++i]);
            ParseLongArg(arg, valBuff, cfg);
        }
    }
    return true;
}

void ArgParser::ParseShortArg(const char* arg, const char* val, SqlmapConfig& cfg)
{
    switch (arg[1])
    {
    case 'u': cfg.url = val; break;
    case 'd': cfg.dbDirectConn = val; break;
    case 'l': cfg.burpLogFile = val; break;
    case 'm': cfg.bulkTargetFile = val; break;
    case 'r': cfg.requestFile = val; break;
    case 'g': cfg.googleDork = val; break;
    case 'c': cfg.configIniFile = val; break;
    case 'o': cfg.enableAllOpt = true; break;
    case 'p': cfg.testParams = Utils::SplitStr(val, ','); break;
    case 'f': cfg.runFingerPrint = true; break;
    case 'a': cfg.dumpAllData = true; break;
    case 'b': cfg.fetchDbBanner = true; break;
    case 'D': cfg.operateDb = val; break;
    case 'T': cfg.operateTable = val; break;
    case 'C': cfg.operateColumn = val; break;
    case 'X': cfg.excludeObj = val; break;
    case 'U': cfg.targetUser = val; break;
    default: break;
    }
}

void ArgParser::ParseLongArg(const char* arg, const char* val, SqlmapConfig& cfg)
{
    std::string opt(arg);
    if (opt == "--url") cfg.url = val;
    else if (opt == "--user-agent") cfg.userAgent = val;
    else if (opt == "--header") cfg.extraHeaders.push_back(val);
    else if (opt == "--method") cfg.httpMethod = val;
    else if (opt == "--data") cfg.postData = val;
    else if (opt == "--param-del") cfg.paramDelimiter = val[0];
    else if (opt == "--cookie") cfg.cookie = val;
    else if (opt == "--cookie-del") cfg.cookieDelimiter = val[0];
    else if (opt == "--live-cookies") cfg.liveCookieFile = val;
    else if (opt == "--load-cookies") cfg.loadCookieFile = val;
    else if (opt == "--drop-set-cookie") cfg.dropSetCookie = true;
    else if (opt == "--http1.0") cfg.httpVer = HTTP_1_0;
    else if (opt == "--http2") cfg.httpVer = HTTP_2;
    else if (opt == "--mobile") cfg.mobileAgent = true;
    else if (opt == "--random-agent") cfg.randomAgent = true;
    else if (opt == "--host") cfg.hostHeader = val;
    else if (opt == "--referer") cfg.referer = val;
    else if (opt == "--auth-type")
    {
        if (val == std::string("Basic")) cfg.authType = AUTH_BASIC;
        if (val == std::string("Digest")) cfg.authType = AUTH_DIGEST;
        if (val == std::string("Bearer")) cfg.authType = AUTH_BEARER;
    }
    else if (opt == "--auth-cred") cfg.authCred = val;
    else if (opt == "--auth-file") cfg.authFile = val;
    else if (opt == "--ignore-proxy") cfg.ignoreProxy = true;
    else if (opt == "--ignore-redirects") cfg.ignoreRedirect = true;
    else if (opt == "--ignore-timeouts") cfg.ignoreTimeout = true;
    else if (opt == "--proxy") cfg.proxyAddr = val;
    else if (opt == "--proxy-cred") cfg.proxyCred = val;
    else if (opt == "--proxy-file") cfg.proxyFile = val;
    else if (opt == "--tor") cfg.useTor = true;
    else if (opt == "--tor-port") cfg.torPort = atoi(val);
    else if (opt == "--check-tor") cfg.checkTorStatus = true;
    else if (opt == "--delay") cfg.requestDelay = atof(val);
    else if (opt == "--timeout") cfg.requestTimeout = atoi(val);
    else if (opt == "--retries") cfg.retryTimes = atoi(val);
    else if (opt == "--skip-urlencode") cfg.skipUrlEncode = true;
    else if (opt == "--force-ssl") cfg.forceSSL = true;
    else if (opt == "--chunked") cfg.useChunked = true;
    else if (opt == "--hpp") cfg.hppPollution = true;
    else if (opt == "--predict-output") cfg.predictResponse = true;
    else if (opt == "--keep-alive") cfg.keepAliveConn = true;
    else if (opt == "--null-connection") cfg.emptyConnDetect = true;
    else if (opt == "--threads") cfg.threadCount = atoi(val);
    else if (opt == "--skip") cfg.skipParams = Utils::SplitStr(val, ',');
    else if (opt == "--skip-static") cfg.skipStaticParam = true;
    else if (opt == "--dbms") cfg.targetDbms = val;
    else if (opt == "--dbms-cred") cfg.dbmsCred = val;
    else if (opt == "--os") cfg.targetOs = val;
    else if (opt == "--invalid-bignum") cfg.useBigIntPayload = true;
    else if (opt == "--invalid-logical") cfg.useLogicPayload = true;
    else if (opt == "--invalid-string") cfg.useStrPayload = true;
    else if (opt == "--no-cast") cfg.closeDataCast = true;
    else if (opt == "--no-escape") cfg.closeEscapeCheck = true;
    else if (opt == "--prefix") cfg.payloadPrefix = val;
    else if (opt == "--suffix") cfg.payloadSuffix = val;
    else if (opt == "--tamper") cfg.tamperList = Utils::SplitStr(val, ',');
    else if (opt == "--level") cfg.testLevel = atoi(val);
    else if (opt == "--risk") cfg.testRisk = atoi(val);
    else if (opt == "--string") cfg.successMatchStr = val;
    else if (opt == "--not-string") cfg.failMatchStr = val;
    else if (opt == "--regexp") cfg.successMatchRegex = val;
    else if (opt == "--code") cfg.successStatusCode = atoi(val);
    else if (opt == "--smart") cfg.smartDetect = true;
    else if (opt == "--text-only") cfg.onlyTextCheck = true;
    else if (opt == "--titles") cfg.onlyTitleCheck = true;
    else if (opt == "--technique") cfg.techFlag = val;
    else if (opt == "--time-sec") cfg.timeDelaySecond = atoi(val);
    else if (opt == "--disable-stats") cfg.disableStatCheck = true;
    else if (opt == "--union-cols") cfg.unionMaxColumn = atoi(val);
    else if (opt == "--union-char") cfg.unionTestChar = val[0];
    else if (opt == "--union-from") cfg.unionFromTable = val;
    else if (opt == "--dns-domain") cfg.dnsExfilDomain = val;
    else if (opt == "--second-url") cfg.secondInjectUrl = val;
    else if (opt == "--current-user") cfg.fetchCurrentUser = true;
    else if (opt == "--current-db") cfg.fetchCurrentDb = true;
    else if (opt == "--hostname") cfg.fetchHostName = true;
    else if (opt == "--is-dba") cfg.checkDbaPriv = true;
    else if (opt == "--users") cfg.enumDbUser = true;
    else if (opt == "--passwords") cfg.enumDbPassword = true;
    else if (opt == "--privileges") cfg.enumPrivilege = true;
    else if (opt == "--roles") cfg.enumDbRole = true;
    else if (opt == "--dbs") cfg.enumAllDb = true;
    else if (opt == "--tables") cfg.enumTable = true;
    else if (opt == "--columns") cfg.enumColumn = true;
    else if (opt == "--schema") cfg.enumSchema = true;
    else if (opt == "--count") cfg.countTableRows = true;
    else if (opt == "--dump") cfg.dumpTableData = true;
    else if (opt == "--dump-all") cfg.dumpAllTableData = true;
    else if (opt == "--search") cfg.searchDbContent = true;
    else if (opt == "--comments") cfg.checkSqlComment = true;
    else if (opt == "--statements") cfg.fetchRunningSql = true;
    else if (opt == "--exclude-sysdbs") cfg.excludeSystemDb = true;
    else if (opt == "--sql-query") cfg.customSql = val;
    else if (opt == "--sql-shell") cfg.openSqlShell = true;
    else if (opt == "--sql-file") cfg.sqlScriptFile = val;
    else if (opt == "--common-tables") cfg.bruteCommonTable = true;
    else if (opt == "--common-columns") cfg.bruteCommonColumn = true;
    else if (opt == "--fake-ip") cfg.enableFakeIp = true;
    else if (opt == "--rand-fake-ip") { cfg.enableFakeIp = true; cfg.randomFakeIp = true; }
    else if (opt == "--set-fake-ip") { cfg.enableFakeIp = true; cfg.fixedFakeIp = val; }
    else if (opt == "--ip-pool")
    {
        cfg.enableFakeIp = true;
        cfg.ipPoolFilePath = val;
        cfg.ipPoolData = Utils::LoadIpPool(val);
    }
    else if (opt == "--raw-socket") cfg.useRawSocket = true;
    else if (opt == "--rand-delay") cfg.randomRequestGap = true;
    else if (opt == "--auto-decode") cfg.autoDecodeEncData = true;
    else if (opt == "--hash-crack") cfg.enableHashDictCrack = true;
    else if (opt == "--dict-file")
    {
        cfg.dictFilePath = val;
        cfg.dictContent = DictCrack::LoadDictFile(val);
    }
    else if (opt == "--char-brute") cfg.enableAsciiBrute = true;
    else if (opt == "--brute-max-len") cfg.bruteMaxCharLen = atoi(val);
    else if (opt == "--brute-timeout") cfg.bruteRunTimeout = atol(val);
    else if (opt == "--auto-param") cfg.autoDetectParam = true;
}