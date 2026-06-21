#include "DataSave.h"
#include <fstream>

bool DataSave::SaveTextData(const std::string& fileName, const std::string& data)
{
    std::ofstream ofs(fileName, std::ios::app);
    if (!ofs) return false;
    ofs << data << "\n";
    ofs.close();
    return true;
}

bool DataSave::ExportToCsv(const std::string& filePath, const std::vector<std::vector<std::string>>& tableData)
{
    std::ofstream ofs(filePath);
    if (!ofs) return false;
    for (auto& row : tableData)
    {
        for (size_t i = 0; i < row.size(); i++)
        {
            if (i > 0) ofs << ",";
            ofs << "\"" << row[i] << "\"";
        }
        ofs << "\n";
    }
    ofs.close();
    return true;
}

bool DataSave::AppendListData(const std::string& fileName, const std::vector<std::string>& list)
{
    for (auto& item : list) SaveTextData(fileName, item);
    return true;
}