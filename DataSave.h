#ifndef DATASAVE_H
#define DATASAVE_H
#include <vector>
#include <string>

class DataSave
{
public:
    static bool SaveTextData(const std::string& fileName, const std::string& data);
    static bool ExportToCsv(const std::string& filePath, const std::vector<std::vector<std::string>>& tableData);
    static bool AppendListData(const std::string& fileName, const std::vector<std::string>& list);
};

#endif