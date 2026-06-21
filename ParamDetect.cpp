#include "ParamDetect.h"
#include "HttpRequest.h"
#include "Detection.h"
#include "Utils.h"

bool ParamDetect::IsHeaderParam(const std::string& param)
{
    return param.substr(0, 8) == "HEADER::";
}

std::vector<std::string> ParamDetect::ExtractGetParam(const std::string& url)
{
    std::vector<std::string> params;
    size_t queryPos = url.find("?");
    if (queryPos == std::string::npos) return params;
    std::string queryStr = url.substr(queryPos + 1);
    auto kvList = Utils::SplitStr(queryStr, '&');
    for (auto& kv : kvList)
    {
        size_t eqPos = kv.find("=");
        if (eqPos != std::string::npos)
            params.push_back(kv.substr(0, eqPos));
    }
    return params;
}

std::vector<std::string> ParamDetect::ExtractPostParam(const std::string& postData)
{
    std::vector<std::string> params;
    auto kvList = Utils::SplitStr(postData, '&');
    for (auto& kv : kvList)
    {
        size_t eqPos = kv.find("=");
        if (eqPos != std::string::npos)
            params.push_back(kv.substr(0, eqPos));
    }
    return params;
}

std::vector<std::string> ParamDetect::ExtractCookieParam(const std::string& cookieStr)
{
    std::vector<std::string> params;
    auto kvList = Utils::SplitStr(cookieStr, ';');
    for (auto& kv : kvList)
    {
        size_t eqPos = kv.find("=");
        if (eqPos != std::string::npos)
            params.push_back(kv.substr(0, eqPos));
    }
    return params;
}

std::vector<std::string> ParamDetect::ExtractHttpHeaderParam()
{
    return {
        "User-Agent",
        "Referer",
        "X-Forwarded-For",
        "X-Real-IP",
        "Accept",
        "Accept-Language"
    };
}

std::string ParamDetect::DetectCloseChar(const SqlmapConfig& cfg, const std::string& param)
{
    std::vector<std::string> testChar = { "'", "\"", ")", "" };
    std::string originResp = HttpRequest::SendRequest(cfg);
    for (auto& ch : testChar)
    {
        SqlmapConfig tempCfg = cfg;
        std::string testPay = ch;
        if (IsHeaderParam(param))
        {
            std::string hKey = param.substr(8);
            tempCfg.extraHeaders.push_back(hKey + ": " + testPay);
        }
        else if (!tempCfg.postData.empty())
            tempCfg.postData = ReplaceParamPayload(tempCfg.postData, param, testPay);
        else
            tempCfg.url = ReplaceParamPayload(tempCfg.url, param, testPay);
        std::string injectResp = HttpRequest::SendRequest(tempCfg);
        if (Detection::CheckInjectVuln(originResp, injectResp, cfg))
            return ch;
    }
    return "";
}

std::string ParamDetect::ReplaceParamPayload(std::string originData, const std::string& param, const std::string& payload)
{
    size_t eqPos = originData.find(param + "=");
    if (eqPos == std::string::npos) return originData;
    size_t valStart = eqPos + param.size() + 1;
    size_t valEnd = originData.find("&", valStart);
    if (valEnd == std::string::npos) valEnd = originData.size();
    originData.replace(valStart, valEnd - valStart, payload);
    return originData;
}

std::string ParamDetect::ReplaceHeaderPayload(std::string headerKey, const std::string& payload)
{
    return headerKey + ": " + payload;
}

void ParamDetect::FullParamDetect(SqlmapConfig& cfg)
{
    std::vector<std::string> getP = ExtractGetParam(cfg.url);
    std::vector<std::string> postP = ExtractPostParam(cfg.postData);
    std::vector<std::string> cookieP = ExtractCookieParam(cfg.cookie);
    std::vector<std::string> headerP = ExtractHttpHeaderParam();

    cfg.detectParams.insert(cfg.detectParams.end(), getP.begin(), getP.end());
    cfg.detectParams.insert(cfg.detectParams.end(), postP.begin(), postP.end());
    cfg.detectParams.insert(cfg.detectParams.end(), cookieP.begin(), cookieP.end());
    for (auto& h : headerP)
        cfg.detectParams.push_back("HEADER::" + h);
}