#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define CURL_NO_OLDIES
#define WIN32_LEAN_AND_MEAN
#define NODEFAULTLIB
#define CURL_DISABLE_DEPRECATED
#include <curl/curl.h>
#include <winsock2.h>
#include <windows.h>
#include "HttpRequest.h"
#include "Utils.h"
#include "Log.h"
#include <algorithm>
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib,"ws2_32.lib")

static size_t WriteCallback(void* contents, size_t size, size_t nmemb, std::string* s)
{
    size_t newLen = size * nmemb;
    s->append((char*)contents, newLen);
    return newLen;
}

static size_t HeaderCallback(char* buffer, size_t size, size_t nitems, void* userdata)
{
    std::string* headerStr = static_cast<std::string*>(userdata);
    headerStr->append(buffer, size * nitems);
    return size * nitems;
}

struct curl_slist* HttpRequest::BuildFakeIpHeader(const SqlmapConfig& cfg)
{
    struct curl_slist* fakeHeaders = nullptr;
    std::string fakeIp;
    if (cfg.randomFakeIp)
        fakeIp = Utils::GenRandomIPv4();
    else if (!cfg.ipPoolData.empty())
        fakeIp = cfg.ipPoolData[cfg.currentIpPos % cfg.ipPoolData.size()];
    else if (!cfg.fixedFakeIp.empty())
        fakeIp = cfg.fixedFakeIp;

    if (!fakeIp.empty())
    {
        fakeHeaders = curl_slist_append(fakeHeaders, ("X-Forwarded-For: " + fakeIp).c_str());
        fakeHeaders = curl_slist_append(fakeHeaders, ("X-Real-IP: " + fakeIp).c_str());
        fakeHeaders = curl_slist_append(fakeHeaders, ("Client-IP: " + fakeIp).c_str());
    }
    return fakeHeaders;
}

static CURL* BuildCurlHandle(const SqlmapConfig& cfg, std::string& respBody, std::string& respHeader)
{
    CURL* curl = curl_easy_init();
    if (!curl) return nullptr;
    curl_easy_setopt(curl, CURLOPT_URL, cfg.url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &respBody);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, HeaderCallback);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &respHeader);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, cfg.requestTimeout);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, cfg.ignoreRedirect ? 0L : 10L);

    if (cfg.httpVer == HTTP_1_0) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_0);
    if (cfg.httpVer == HTTP_2) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2_0);

    if (cfg.forceSSL)
    {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    }

    std::string ua = cfg.userAgent;
    if (cfg.randomAgent) ua = Utils::GetRandomUserAgent();
    if (cfg.mobileAgent) ua = "Mozilla/5.0 (Android 14; Mobile) Chrome/120.0.0.0 Mobile Safari/537.36";
    if (!ua.empty()) curl_easy_setopt(curl, CURLOPT_USERAGENT, ua.c_str());

    if (!cfg.cookie.empty()) curl_easy_setopt(curl, CURLOPT_COOKIE, cfg.cookie.c_str());

    struct curl_slist* headers = HttpRequest::BuildFakeIpHeader(cfg);
    if (!cfg.hostHeader.empty()) headers = curl_slist_append(headers, ("Host: " + cfg.hostHeader).c_str());
    if (!cfg.referer.empty()) headers = curl_slist_append(headers, ("Referer: " + cfg.referer).c_str());
    for (auto& h : cfg.extraHeaders) headers = curl_slist_append(headers, h.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    if (!cfg.ignoreProxy && !cfg.proxyAddr.empty())
    {
        curl_easy_setopt(curl, CURLOPT_PROXY, cfg.proxyAddr.c_str());
        if (!cfg.proxyCred.empty()) curl_easy_setopt(curl, CURLOPT_PROXYUSERPWD, cfg.proxyCred.c_str());
    }
    if (cfg.useTor)
    {
        curl_easy_setopt(curl, CURLOPT_PROXY, "127.0.0.1:9050");
        curl_easy_setopt(curl, CURLOPT_PROXYTYPE, CURLPROXY_SOCKS5);
    }
    if (cfg.keepAliveConn) curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 0L);
    return curl;
}


std::string HttpRequest::HttpGet(const SqlmapConfig& cfg)
{
    std::string respBody, respHeader;
    CURL* curl = BuildCurlHandle(cfg, respBody, respHeader);
    if (!curl) return "";
    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    if (cfg.randomRequestGap) Utils::RandomSleep(0.2, 1.2);
    else Utils::SleepSecond(cfg.requestDelay);
    return respBody;
}

std::string HttpRequest::HttpPost(const SqlmapConfig& cfg)
{
    std::string respBody, respHeader;
    CURL* curl = BuildCurlHandle(cfg, respBody, respHeader);
    if (!curl) return "";
    std::string postData = cfg.postData;
    if (!cfg.skipUrlEncode) postData = Utils::UrlEncode(postData);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, postData.c_str());
    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    if (cfg.randomRequestGap) Utils::RandomSleep(0.2, 1.2);
    else Utils::SleepSecond(cfg.requestDelay);
    return respBody;
}

std::string HttpRequest::SendRequest(const SqlmapConfig& cfg)
{
    if (cfg.useRawSocket) return RawSocketGet(cfg);
    if (cfg.httpMethod == "POST" || !cfg.postData.empty())
        return HttpPost(cfg);
    return HttpGet(cfg);
}

std::string HttpRequest::FetchCsrfToken(SqlmapConfig& cfg)
{
    return "";
}

std::string HttpRequest::RawSocketGet(const SqlmapConfig& cfg)
{
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in serverAddr{};
    std::string domain = cfg.url;
    size_t hostStart = domain.find("http://") == 0 ? 7 : 0;
    size_t hostEnd = domain.find("/", hostStart);
    std::string host = domain.substr(hostStart, hostEnd - hostStart);
    std::string path = domain.substr(hostEnd);

    hostent* hostEnt = gethostbyname(host.c_str());
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(80);
    memcpy(&serverAddr.sin_addr, hostEnt->h_addr, hostEnt->h_length);
    connect(sock, (sockaddr*)&serverAddr, sizeof(serverAddr));

    std::string fakeIp;
    if (cfg.randomFakeIp) fakeIp = Utils::GenRandomIPv4();
    else if (!cfg.ipPoolData.empty()) fakeIp = cfg.ipPoolData[cfg.currentIpPos % cfg.ipPoolData.size()];
    else if (!cfg.fixedFakeIp.empty()) fakeIp = cfg.fixedFakeIp;

    std::string req = "GET " + path + " HTTP/1.1\r\nHost:" + host + "\r\n";
    if (!fakeIp.empty())
    {
        req += "X-Forwarded-For:" + fakeIp + "\r\n";
        req += "X-Real-IP:" + fakeIp + "\r\n";
    }
    req += "User-Agent:" + Utils::GetRandomUserAgent() + "\r\nConnection:close\r\n\r\n";
    send(sock, req.c_str(), (int)req.size(), 0);
    char recvBuf[4096] = { 0 };
    recv(sock, recvBuf, sizeof(recvBuf), 0);
    closesocket(sock);
    WSACleanup();
    std::string resp(recvBuf);
    size_t bodyPos = resp.find("\r\n\r\n");
    if (bodyPos != std::string::npos) resp = resp.substr(bodyPos + 4);
    return resp;
}
// 伪造随机IP地址
std::string HttpRequest::BuildFakeIpHeader()
{
    char ip[16];
    int a = rand() % 254 + 1;
    int b = rand() % 255;
    int c = rand() % 255;
    int d = rand() % 254 + 1;
    sprintf_s(ip, "%d.%d.%d.%d", a, b, c, d);

    char header[256];
    sprintf_s(header, "X-Forwarded-For: %s\r\nX-Real-IP: %s", ip, ip);
    return header;
}