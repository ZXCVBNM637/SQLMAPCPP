#ifndef BRUTEFORCE_H
#define BRUTEFORCE_H
#include "Config.h"
#include "FingerPrint.h"
#include <vector>
#include <string>

class BruteForce
{
public:
    static std::vector<std::string> BruteCommonTable(const SqlmapConfig& cfg, const std::string& dbName, DBType dbType);
    static std::vector<std::string> BruteCommonColumn(const SqlmapConfig& cfg, const std::string& tableName, DBType dbType);
};

#endif