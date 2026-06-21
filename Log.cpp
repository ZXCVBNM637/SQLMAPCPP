#include "Log.h"
#include <fstream>
#include <ctime>
#include <iostream>

std::string Log::logFilePath;

void Log::InitLog(const std::string& logName)
{
    logFilePath = logName + "_" + GetTimeStamp() + ".log";
}

std::string Log::GetTimeStamp()
{
    std::time_t now = time(nullptr);
    struct tm tm_buf = {};
    localtime_s(&tm_buf, &now);
    char buf[64] = { 0 };
    strftime(buf, sizeof(buf), "%Y%m%d_%H%M%S", &tm_buf);
    return std::string(buf);
}

std::string Log::LevelToString(LogLevel level)
{
    switch (level)
    {
    case LOG_INFO: return "[INFO]";
    case LOG_WARN: return "[WARN]";
    case LOG_ERROR: return "[ERROR]";
    case LOG_SUCCESS: return "[SUCCESS]";
    default: return "[UNK]";
    }
}

void Log::WriteLog(LogLevel level, const std::string& msg)
{
    std::ofstream ofs(logFilePath, std::ios::app);
    if (!ofs.is_open()) return;
    ofs << GetTimeStamp() << " " << LevelToString(level) << " " << msg << "\n";
    ofs.close();
}

void Log::PrintConsole(LogLevel level, const std::string& msg)
{
    std::cout << LevelToString(level) << " " << msg << std::endl;
    WriteLog(level, msg);
}

void Log::CloseLog() {}