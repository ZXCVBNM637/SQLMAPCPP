#ifndef LOG_H
#define LOG_H
#include <string>

enum LogLevel
{
    LOG_INFO,
    LOG_WARN,
    LOG_ERROR,
    LOG_SUCCESS
};

class Log
{
public:
    static void InitLog(const std::string& logName);
    static void WriteLog(LogLevel level, const std::string& msg);
    static void PrintConsole(LogLevel level, const std::string& msg);
    static void CloseLog();
private:
    static std::string logFilePath;
    static std::string GetTimeStamp();
    static std::string LevelToString(LogLevel level);
};

#endif