#include "amcache.hpp"
#include "hive.hpp"
#include "sqlite_read.hpp"
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <map>
#include <set>

namespace amc {

std::string normalizeSha1(const std::string& s) {
    std::string o;
    for (char c : s)
        if (isxdigit((unsigned char)c)) o += char(tolower((unsigned char)c));
    if (o.size() == 44 && o.compare(0, 4, "0000") == 0) o = o.substr(4);
    return o.size() == 40 ? o : std::string();
}

// lower case, without folder, .mui, extension and "(2)" / "- copy" endings
static std::string stem(std::string s) {
    for (auto& c : s) c = char(tolower((unsigned char)c));
    s = s.substr(s.find_last_of("\\/") + 1);
    auto cut = [&](const std::string& end) {
        if (s.size() <= end.size() || s.compare(s.size() - end.size(), end.size(), end) != 0) return false;
        s.resize(s.size() - end.size());
        return true;
    };
    auto trim = [&] { while (!s.empty() && s.back() == ' ') s.pop_back(); };
    trim();
    cut(".mui");
    for (const char* e : {".exe", ".dll", ".sys", ".scr", ".com"}) if (cut(e)) break;
    trim();
    if (!s.empty() && s.back() == ')') {
        size_t i = s.size() - 1;
        while (i > 0 && isdigit((unsigned char)s[i - 1])) i--;
        if (i > 1 && i < s.size() - 1 && s[i - 1] == '(') { s.resize(i - 1); trim(); }
    }
    cut(" - copy");
    return s;
}
bool isRenamed(const std::string& name, const std::string& original) {
    std::string a = stem(name), b = stem(original);
    return !a.empty() && !b.empty() && a != b;
}

namespace {

typedef std::multimap<uint32_t, const HiveKey*> DeletedMap;

struct Item {
    std::string key;
    uint64_t lastWrite = 0;
    bool deleted = false;
    std::vector<std::pair<std::string, std::string>> vals;
    std::string get(const std::string& n) const {
        for (auto& v : vals) if (v.first == n) return v.second;
        return "";
    }
};

std::string lower(std::string s) { for (auto& c : s) c = char(tolower((unsigned char)c)); return s; }
uint64_t parseU64(const std::string& s) { return strtoull(s.c_str(), nullptr, 10); }

Item fromKey(const Hive& h, const HiveKey& k) {
    Item it;
    it.key = k.name;
    it.lastWrite = k.lastWrite;
    it.deleted = k.deleted;
    for (auto& v : h.values(k.offset)) it.vals.emplace_back(v.name, v.text());
    return it;
}

// Live subkeys of a key plus deleted keys whose parent it was (unless a live key of that name exists).
std::vector<Item> keyItems(const Hive& h, uint32_t off, const DeletedMap& deleted) {
    std::vector<Item> items;
    std::set<std::string> names;
    HiveKey k;
    if (!off) return items;
    for (uint32_t s : h.subkeys(off))
        if (h.key(s, k)) { names.insert(k.name); items.push_back(fromKey(h, k)); }
    auto range = deleted.equal_range(off);
    for (auto i = range.first; i != range.second; ++i)
        if (names.insert(i->second->name).second) items.push_back(fromKey(h, *i->second));
    return items;
}

// Rows of an Inventory*.db table as items, LastModified as the last write time.
std::vector<Item> dbItems(const SqlTable& st) {
    std::vector<Item> items;
    for (auto& r : st.rows) {
        Item it;
        for (size_t i = 0; i < st.cols.size(); i++) {
            std::string col = lower(st.cols[i]);
            if (col == "itemkey") it.key = r[i];
            else if (col == "lastmodified") it.lastWrite = parseU64(r[i]);
            else it.vals.emplace_back(st.cols[i], r[i]);
        }
        items.push_back(std::move(it));
    }
    return items;
}

// The newest item of each key: a database can hold old copies of a row, and both the hive and a database can have it.
std::vector<Item> newest(std::vector<Item> items) {
    std::map<std::string, size_t> byKey;
    std::vector<Item> out;
    for (auto& it : items) {
        auto ins = byKey.emplace(it.key, out.size());
        if (it.key.empty() || ins.second) out.push_back(std::move(it));
        else if (it.lastWrite > out[ins.first->second].lastWrite) out[ins.first->second] = std::move(it);
    }
    return out;
}

// Windows 7/8 value names are hexadecimal numbers
const std::map<std::string, const char*> kOldNames = {
    {"0", "ProductName"}, {"1", "Publisher"}, {"2", "FileVersionNumber"}, {"3", "Language"}, {"4", "SwitchBackContext"},
    {"5", "Version"}, {"6", "Size"}, {"7", "SizeOfImage"}, {"8", "PEHeaderHash"}, {"9", "PEHeaderChecksum"},
    {"a", "BinProductVersion"}, {"b", "BinFileVersion"}, {"c", "FileDescription"}, {"d", "LinkerVersion"}, {"f", "LinkDate"},
    {"10", "BinaryType"}, {"11", "RecordedModified"}, {"12", "RecordedCreated"}, {"15", "LowerCaseLongPath"},
    {"16", "IsLocal"}, {"17", "RecordedModified2"}, {"100", "ProgramId"}, {"101", "FileId"}, {"106", "GuessProgramId"}};

void renameOld(Item& it) {
    for (auto& v : it.vals) {
        auto f = kOldNames.find(lower(v.first));
        if (f == kOldNames.end()) continue;
        v.first = f->second;
        if (v.first.rfind("Recorded", 0) == 0) v.second = filetimeText(parseU64(v.second)) + " UTC";
        else if (v.first == "LinkDate" && parseU64(v.second)) v.second = filetimeText((parseU64(v.second) + 11644473600ULL) * 10000000ULL) + " UTC";
    }
}

// Driver records use other value names, and the path (with / instead of \) is the key itself.
void renameDriver(Item& it) {
    for (auto& v : it.vals) {
        if (v.first == "DriverName") v.first = "Name";
        else if (v.first == "DriverId") v.first = "FileId";
        else if (v.first == "DriverCompany") v.first = "Publisher";
    }
    if (!it.get("LowerCaseLongPath").empty()) return;
    std::string path = it.key;
    std::replace(path.begin(), path.end(), '/', '\\');
    it.vals.emplace_back("LowerCaseLongPath", path);
}

void addFiles(const std::vector<Item>& items, const std::map<std::string, std::string>& programs, std::vector<Entry>& out, bool driver = false) {
    for (auto& it : items) {
        Entry e;
        e.path = it.get("LowerCaseLongPath");
        e.name = it.get("Name");
        if (e.name.empty()) e.name = e.path.substr(e.path.find_last_of('\\') + 1);
        if (e.name.empty() && e.path.empty()) continue;
        if (it.deleted) {                                    // space can be used again after a delete: the parts must still belong together
            std::string hash = it.get("LongPathHash"), base = lower(e.path.substr(e.path.find_last_of('\\') + 1));
            if (e.path.empty() || base != lower(e.name) || (!hash.empty() && lower(hash) != lower(it.key))) continue;
        }
        e.sha1 = normalizeSha1(it.get("FileId"));
        e.size = parseU64(it.get("Size"));
        e.recorded = it.lastWrite;
        e.recovered = it.deleted;
        e.driver = driver;
        auto p = programs.find(it.get("ProgramId"));
        if (p != programs.end()) e.program = p->second;
        for (auto& v : it.vals)
            if (!v.second.empty() && v.first != "LowerCaseLongPath" && v.first != "Name" && v.first != "FileId" && v.first != "Size") e.vals.push_back(v);
        out.push_back(std::move(e));
    }
}

} // namespace

bool parseAmcache(const Source& src, Parsed& out, std::string& err) {
    std::vector<Item> files, programs, drivers;
    std::map<std::string, std::string> names;                // program id -> name
    Hive h;
    if (!src.hive.empty()) {
        if (!h.load(src.hive, err)) return false;
        if (h.dirty()) {
            std::string msg = "no .LOG files";
            if (src.logs.empty() || !h.applyLogs(src.logs, msg)) out.notes.push_back("Hive is dirty, newest changes may be missing (" + msg + ")");
        }
        if (!h.find("Root")) { err = "Not an Amcache hive"; return false; }
        std::vector<HiveKey> deletedKeys = h.deletedKeys();
        std::sort(deletedKeys.begin(), deletedKeys.end(), [](const HiveKey& a, const HiveKey& b) { return a.lastWrite > b.lastWrite; });   // the newest copy wins
        DeletedMap deleted;
        for (auto& d : deletedKeys) deleted.emplace(d.parent, &d);

        files = keyItems(h, h.find("Root\\InventoryApplicationFile"), deleted);
        programs = keyItems(h, h.find("Root\\InventoryApplication"), deleted);
        drivers = keyItems(h, h.find("Root\\InventoryDriverBinary"), deleted);

        for (auto& p : keyItems(h, h.find("Root\\Programs"), deleted)) names[p.key] = p.get("0");
        if (uint32_t volumes = h.find("Root\\File"))
            for (uint32_t v : h.subkeys(volumes)) {
                auto old = keyItems(h, v, deleted);
                for (auto& it : old) renameOld(it);
                addFiles(old, names, out.files);
            }
    }
    for (auto& d : src.dbs) {
        std::vector<SqlTable> tables;
        std::string e;
        if (!readSqlite(d.db, d.wal, tables, e)) { out.notes.push_back(d.name + ".db could not be read: " + e); continue; }
        for (auto& t : tables) {
            if (lower(t.name).rfind("metadata", 0) == 0) continue;
            auto items = dbItems(t);
            std::string name = lower(d.name);
            auto& dst = name == "inventoryapplicationfile" ? files : name == "inventorydriverbinary" ? drivers : programs;
            dst.insert(dst.end(), items.begin(), items.end());
        }
    }
    for (auto& p : programs) {
        std::string id = p.get("ProgramId");
        names[id.empty() ? p.key : id] = p.get("Name");
    }
    addFiles(newest(std::move(files)), names, out.files);
    drivers = newest(std::move(drivers));
    for (auto& it : drivers) renameDriver(it);
    addFiles(drivers, names, out.files, true);
    if (out.files.empty()) { err = "No Amcache file records found"; return false; }
    return true;
}

} // namespace amc
