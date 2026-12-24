// Registry hive (regf) reader: keys, values, transaction logs and keys left in free cells.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace amc {

struct HiveValue {
    std::string name;            // "" is the default value
    uint32_t type = 0;           // REG_SZ = 1, REG_EXPAND_SZ = 2, REG_BINARY = 3, REG_DWORD = 4, REG_MULTI_SZ = 7, REG_QWORD = 11
    std::vector<uint8_t> data;
    std::string text() const;    // data as display text
};

struct HiveKey {
    uint32_t offset = 0;         // cell offset (relative to the first hive bin)
    std::string name;
    uint64_t lastWrite = 0;      // FILETIME
    uint32_t parent = 0;
    bool deleted = false;        // found in a free cell
};

class Hive {
public:
    bool load(std::vector<uint8_t> file, std::string& err);
    bool dirty() const { return seq1_ != seq2_; }
    // Applies new-format (HvLE) entries from the .LOG1/.LOG2 files; returns how many entries were applied.
    int applyLogs(const std::vector<std::vector<uint8_t>>& logs, std::string& msg);

    bool key(uint32_t off, HiveKey& out) const;
    std::vector<uint32_t> subkeys(uint32_t off) const;
    std::vector<HiveValue> values(uint32_t off) const;
    uint32_t find(const std::string& path) const;            // "Root\\InventoryApplicationFile"; 0 if missing
    std::vector<HiveKey> deletedKeys();               // nk records in free cells

private:
    const uint8_t* cell(uint32_t off, int32_t* size = nullptr) const;
    void listInto(uint32_t listOff, std::vector<uint32_t>& out, int depth) const;
    bool parseNk(const uint8_t* p, size_t avail, HiveKey& out) const;
    bool readData(uint32_t off, uint32_t size, std::vector<uint8_t>& out) const;

    bool reused(uint32_t off, bool deleted) const;          // a deleted key points to space that is in use again

    std::vector<uint8_t> f_;
    std::map<uint32_t, uint32_t> free_;                     // free cells: start -> end, filled by deletedKeys
    uint32_t seq1_ = 0, seq2_ = 0, root_ = 0, binsSize_ = 0, minor_ = 0;
};

std::string utf16ToUtf8(const uint8_t* p, size_t bytes);
std::string filetimeText(uint64_t ft);                      // "yyyy-MM-dd HH:mm:ss" UTC, "" for 0

} // namespace amc
