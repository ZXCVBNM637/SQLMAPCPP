#ifndef INJECTTECH_H
#define INJECTTECH_H
#include "Config.h"
#include <vector>
#include <string>

class InjectTech
{
public:
    static int DetectUnionColumnNum(const SqlmapConfig& cfg);
    static bool DetectTimeInject(const SqlmapConfig& cfg);
    static bool DetectBoolInject(const SqlmapConfig& cfg);
    static bool DetectStackInject(const SqlmapConfig& cfg);
    static bool DetectErrorInject(const SqlmapConfig& cfg);
    static bool DetectDnsExfilInject(const SqlmapConfig& cfg);
    static bool DetectSecondOrderInject(const SqlmapConfig& cfg);
    static void ParseTechFlag(SqlmapConfig& cfg);
};

#endif