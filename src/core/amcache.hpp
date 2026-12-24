// Turns an Amcache hive (and the Inventory*.db files of newer builds) into one list of file records.
#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace amc {

struct Entry {
    std::string name, path, sha1;            // sha1: lower case, "" if not recorded
    uint64_t size = 0;                       // 0 if not recorded
    uint64_t recorded = 0;                   // last write time of the record (FILETIME)
    bool driver = false;                     // from the driver records
    bool recovered = false;                  // the record itself was deleted from the hive
    std::string program;                     // installed program it belongs to, "" if none
    std::vector<std::pair<std::string, std::string>> vals;   // every other recorded value
};

struct Database {
    std::string name;                        // file name without extension, e.g. InventoryApplicationFile
    std::vector<uint8_t> db, wal;
};

struct Source {
    std::vector<uint8_t> hive;               // may be empty when only databases exist
    std::vector<std::vector<uint8_t>> logs;  // .LOG1 / .LOG2
    std::vector<Database> dbs;
};

struct Parsed {
    std::vector<Entry> files;
    std::vector<std::string> notes;          // problems met while reading
};

bool parseAmcache(const Source& src, Parsed& out, std::string& err);
// The exe's original name (from its version info) is not the name it has now. Copies like "x (2).exe" do not count.
bool isRenamed(const std::string& name, const std::string& original);
std::string normalizeSha1(const std::string& s);   // drops the "0000" prefix; "" if not a SHA1

} // namespace amc
