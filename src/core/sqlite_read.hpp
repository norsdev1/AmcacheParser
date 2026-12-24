// Read-only SQLite file reader (tables only), used for the Inventory*.db files of newer Windows 11 builds.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace amc {

struct SqlTable {
    std::string name;
    std::vector<std::string> cols;
    std::vector<std::vector<std::string>> rows;
};

// wal may be empty; committed frames in it take the place of the pages they hold.
bool readSqlite(const std::vector<uint8_t>& db, const std::vector<uint8_t>& wal, std::vector<SqlTable>& out, std::string& err);

} // namespace amc
