#ifndef HTTPREQUEST_H
#define HTTPREQUEST_H

#include <string>
#include "Config.h"
#include <curl/curl.h>

class HttpRequest
{
public:
    static std::string BuildFakeIpHeader();
    static std::string HttpGet(const SqlmapConfig& cfg);
    static std::string HttpPost(const SqlmapConfig& cfg);
    static std::string SendRequest(const SqlmapConfig& cfg);
    static std::string FetchCsrfToken(SqlmapConfig& cfg);
    static struct curl_slist* BuildFakeIpHeader(const SqlmapConfig& cfg);
    static std::string RawSocketGet(const SqlmapConfig& cfg);
};

#endif