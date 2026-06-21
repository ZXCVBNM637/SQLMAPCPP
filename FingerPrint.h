#ifndef FINGERPRINT_H
#define FINGERPRINT_H
#include "Config.h"
#include <string>

enum DBType
{
    DB_UNKNOWN,
    DB_MYSQL,
    DB_MSSQL,
    DB_ORACLE,
    DB_POSTGRESQL,
    DB_SQLITE
};

class FingerPrint
{
public:
    static DBType ScanDbFinger(const SqlmapConfig& cfg);
    static std::string GetDbTypeName(DBType type);
};

#endif