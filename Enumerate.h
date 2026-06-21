#ifndef ENUMERATE_H
#define ENUMERATE_H
#include "Config.h"
#include "FingerPrint.h"
#include <vector>
#include <string>

class Enumerate
{
public:
    static std::string FetchDbVersion(const SqlmapConfig& cfg);
    static std::string FetchCurrentUser(const SqlmapConfig& cfg);
    static std::string FetchCurrentDatabase(const SqlmapConfig& cfg);
    static std::vector<std::string> EnumAllDatabase(const SqlmapConfig& cfg, DBType dbType);
    static std::vector<std::string> EnumTableByDb(const std::string& dbName, const SqlmapConfig& cfg, DBType dbType);
    static std::string BinaryBlindFetchData(const std::string& sql, const SqlmapConfig& cfg, DBType dbType, const std::string& closeChar);
    static std::vector<std::string> ParseEncryptRow(const std::vector<std::string>& rowData, SqlmapConfig& cfg);
    static std::vector<std::vector<std::string>> DumpTableContent(const std::string& db, const std::string& table, SqlmapConfig& cfg, DBType dbType);
    static int CountTableRows(const std::string& db, const std::string& table, const SqlmapConfig& cfg);
};

#endif