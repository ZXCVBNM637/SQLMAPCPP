#ifndef ARGPARSER_H
#define ARGPARSER_H
#include "Config.h"

class ArgParser
{
public:
    static bool ParseArgs(int argc, char* argv[], SqlmapConfig& cfg);
private:
    static void ParseShortArg(const char* arg, const char* val, SqlmapConfig& cfg);
    static void ParseLongArg(const char* arg, const char* val, SqlmapConfig& cfg);
};

#endif