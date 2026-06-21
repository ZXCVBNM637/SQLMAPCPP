#include "Config.h"

SqlmapConfig::SqlmapConfig()
{
    paramDelimiter = '&';
    cookieDelimiter = ';';
    httpVer = HTTP_1_1;
    authType = AUTH_NONE;
    torType = TOR_SOCKS5;
    requestDelay = 0.0;
    requestTimeout = 30;
    retryTimes = 3;
    threadCount = 1;
    testLevel = 1;
    testRisk = 1;
    techFlag = "BEUSTQ";
    timeDelaySecond = 5;
    unionMaxColumn = 10;
    unionTestChar = '1';
    csrfRetryCount = 0;
    dumpStartIndex = 0;
    dumpStopIndex = 20;

    dropSetCookie = false;
    mobileAgent = false;
    randomAgent = false;
    ignoreProxy = false;
    ignoreRedirect = false;
    ignoreTimeout = false;
    useTor = false;
    checkTorStatus = false;
    skipUrlEncode = false;
    skipXmlEncode = false;
    forceSSL = false;
    useChunked = false;
    hppPollution = false;
    enableAllOpt = false;
    predictResponse = false;
    keepAliveConn = false;
    emptyConnDetect = false;
    skipStaticParam = false;
    useBigIntPayload = false;
    useLogicPayload = false;
    useStrPayload = false;
    closeDataCast = false;
    closeEscapeCheck = false;
    smartDetect = false;
    onlyTextCheck = false;
    onlyTitleCheck = false;
    disableStatCheck = false;
    runFingerPrint = false;
    dumpAllData = false;
    fetchDbBanner = false;
    fetchCurrentUser = false;
    fetchCurrentDb = false;
    fetchHostName = false;
    checkDbaPriv = false;
    enumDbUser = false;
    enumDbPassword = false;
    enumPrivilege = false;
    enumDbRole = false;
    enumAllDb = false;
    enumTable = false;
    enumColumn = false;
    enumSchema = false;
    countTableRows = false;
    dumpTableData = false;
    dumpAllTableData = false;
    searchDbContent = false;
    checkSqlComment = false;
    fetchRunningSql = false;
    excludeSystemDb = false;
    openSqlShell = false;
    bruteCommonTable = false;
    bruteCommonColumn = false;

    enableFakeIp = false;
    randomFakeIp = false;
    currentIpPos = 0;
    useRawSocket = false;
    randomRequestGap = false;

    autoDecodeEncData = false;
    enableHashDictCrack = false;

    enableAsciiBrute = false;
    bruteMaxCharLen = 15;
    bruteRunTimeout = 600;

    autoDetectParam = false;
    injectCloseChar = "";
}