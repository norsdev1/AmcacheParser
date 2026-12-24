#include "sqlite_read.hpp"
#include "hive.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <set>

namespace amc {
namespace {

uint32_t be16(const uint8_t* p) { return uint32_t(p[0]) << 8 | p[1]; }
uint32_t be32(const uint8_t* p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }

struct Reader {
    const std::vector<uint8_t>& db;
    const std::vector<uint8_t>& wal;
    std::map<uint32_t, size_t> walPages;   // page number -> offset of the page in the WAL
    uint32_t ps = 0, usable = 0, enc = 1;

    Reader(const std::vector<uint8_t>& d, const std::vector<uint8_t>& w) : db(d), wal(w) {}

    void loadWal() {
        if (wal.size() < 32) return;
        uint32_t magic = be32(&wal[0]);
        if ((magic & 0xFFFFFFFE) != 0x377F0682 || be32(&wal[8]) != ps) return;
        // shortcut: frame checksums are not verified, only the salts; fine for copies of a live database
        uint32_t s1 = be32(&wal[16]), s2 = be32(&wal[20]);
        std::map<uint32_t, size_t> pending;
        for (size_t off = 32; off + 24 + ps <= wal.size(); off += 24 + ps) {
            if (be32(&wal[off + 8]) != s1 || be32(&wal[off + 12]) != s2) break;
            pending[be32(&wal[off])] = off + 24;
            if (be32(&wal[off + 4])) {           // commit frame
                for (auto& kv : pending) walPages[kv.first] = kv.second;
                pending.clear();
            }
        }
    }

    const uint8_t* page(uint32_t n) const {
        if (n == 0) return nullptr;
        auto it = walPages.find(n);
        if (it != walPages.end()) return &wal[it->second];
        uint64_t off = uint64_t(n - 1) * ps;
        if (off + ps > db.size()) return nullptr;
        return &db[off];
    }

    static uint64_t varint(const uint8_t* p, const uint8_t* end, size_t& used) {
        uint64_t v = 0;
        for (int i = 0; i < 9; i++) {
            if (p + i >= end) { used = i; return v; }
            if (i == 8) { v = v << 8 | p[i]; used = 9; return v; }
            v = v << 7 | (p[i] & 0x7F);
            if (!(p[i] & 0x80)) { used = i + 1; return v; }
        }
        used = 9;
        return v;
    }

    // Collects a cell's payload, following overflow pages.
    bool payload(const uint8_t* pg, const uint8_t* p, uint64_t total, bool table, std::vector<uint8_t>& out) const {
        uint64_t U = usable;
        uint64_t X = table ? U - 35 : ((U - 12) * 64 / 255) - 23;
        uint64_t M = ((U - 12) * 32 / 255) - 23;
        uint64_t local = total;
        if (total > X) {
            uint64_t K = M + ((total - M) % (U - 4));
            local = K <= X ? K : M;
        }
        if (p + local > pg + ps) return false;
        out.assign(p, p + local);
        if (local == total) return true;
        if (p + local + 4 > pg + ps) return false;
        uint32_t next = be32(p + local);
        std::set<uint32_t> seen;
        while (next && out.size() < total && seen.insert(next).second) {
            const uint8_t* ov = page(next);
            if (!ov) return false;
            size_t take = size_t(std::min<uint64_t>(total - out.size(), U - 4));
            out.insert(out.end(), ov + 4, ov + 4 + take);
            next = be32(ov);
        }
        return out.size() == total;
    }

    // Calls fn(rowid, payload) for each row of a table (rowid b-tree) or entry of an index b-tree.
    void walk(uint32_t pgno, const std::function<void(int64_t, const std::vector<uint8_t>&)>& fn, std::set<uint32_t>& seen, int depth) const {
        const uint8_t* pg = page(pgno);
        if (!pg || depth > 40 || !seen.insert(pgno).second) return;
        const uint8_t* h = pg + (pgno == 1 ? 100 : 0);
        uint8_t type = h[0];
        uint32_t n = be16(h + 3);
        bool interior = type == 0x05 || type == 0x02;
        const uint8_t* ptrs = h + (interior ? 12 : 8);
        const uint8_t* end = pg + ps;
        std::vector<uint8_t> buf;
        for (uint32_t i = 0; i < n && ptrs + i * 2 + 2 <= end; i++) {
            uint32_t co = be16(ptrs + i * 2);
            if (co < 8 || co >= ps) continue;
            const uint8_t* c = pg + co;
            size_t u1 = 0, u2 = 0;
            if (type == 0x0D) {
                uint64_t size = varint(c, end, u1);
                int64_t rowid = int64_t(varint(c + u1, end, u2));
                if (payload(pg, c + u1 + u2, size, true, buf)) fn(rowid, buf);
            } else if (type == 0x05) {
                if (c + 4 <= end) walk(be32(c), fn, seen, depth + 1);
            } else if (type == 0x0A) {
                uint64_t size = varint(c, end, u1);
                if (payload(pg, c + u1, size, false, buf)) fn(0, buf);
            } else if (type == 0x02) {
                if (c + 4 > end) continue;
                walk(be32(c), fn, seen, depth + 1);
                uint64_t size = varint(c + 4, end, u1);
                if (payload(pg, c + 4 + u1, size, false, buf)) fn(0, buf);
            }
        }
        if (interior) walk(be32(h + 8), fn, seen, depth + 1);
    }

    std::vector<std::string> record(const std::vector<uint8_t>& r) const {
        std::vector<std::string> vals;
        const uint8_t* p = r.data();
        const uint8_t* end = p + r.size();
        size_t used;
        uint64_t hsize = varint(p, end, used);
        if (hsize > r.size()) return vals;
        const uint8_t* hp = p + used;
        const uint8_t* dp = p + hsize;
        static const char* hx = "0123456789ABCDEF";
        while (hp < p + hsize) {
            uint64_t t = varint(hp, p + hsize, used);
            hp += used;
            std::string v;
            if (t >= 1 && t <= 6) {
                static const int sz[] = {0, 1, 2, 3, 4, 6, 8};
                int n = sz[t];
                if (dp + n > end) break;
                int64_t x = (dp[0] & 0x80) ? -1 : 0;
                for (int i = 0; i < n; i++) x = int64_t(uint64_t(x) << 8 | dp[i]);
                v = std::to_string(x);
                dp += n;
            } else if (t == 7) {
                if (dp + 8 > end) break;
                uint64_t bits = 0;
                for (int i = 0; i < 8; i++) bits = bits << 8 | dp[i];
                double d;
                memcpy(&d, &bits, 8);
                char b[40];
                snprintf(b, sizeof b, "%.15g", d);
                v = b;
                dp += 8;
            } else if (t == 8 || t == 9) {
                v = t == 8 ? "0" : "1";
            } else if (t >= 12) {
                uint64_t n = (t - 12) / 2;
                if (dp + n > end) break;
                if (t & 1) {
                    if (enc == 1) v.assign(reinterpret_cast<const char*>(dp), size_t(n));
                    else if (enc == 2) v = utf16ToUtf8(dp, size_t(n));
                    else { std::vector<uint8_t> sw(dp, dp + n); for (size_t i = 0; i + 1 < sw.size(); i += 2) std::swap(sw[i], sw[i + 1]); v = utf16ToUtf8(sw.data(), sw.size()); }
                } else {
                    for (uint64_t i = 0; i < n; i++) { v += hx[dp[i] >> 4]; v += hx[dp[i] & 15]; }
                }
                dp += n;
            }
            vals.push_back(std::move(v));
        }
        return vals;
    }
};

std::string upper(std::string s) { for (auto& c : s) c = char(toupper((unsigned char)c)); return s; }

std::string unquote(std::string s) {
    while (!s.empty() && isspace((unsigned char)s.back())) s.pop_back();
    size_t i = 0;
    while (i < s.size() && isspace((unsigned char)s[i])) i++;
    s = s.substr(i);
    if (s.size() >= 2 && (s[0] == '"' || s[0] == '`' || s[0] == '[' || s[0] == '\'')) {
        char close = s[0] == '[' ? ']' : s[0];
        size_t e = s.find(close, 1);
        return s.substr(1, e == std::string::npos ? std::string::npos : e - 1);
    }
    size_t e = 0;
    while (e < s.size() && !isspace((unsigned char)s[e]) && s[e] != '(' && s[e] != ',') e++;
    return s.substr(0, e);
}

std::vector<std::string> splitTop(const std::string& s) {
    std::vector<std::string> parts;
    int depth = 0;
    char quote = 0;
    std::string cur;
    for (char c : s) {
        if (quote) { if (c == quote) quote = 0; cur += c; continue; }
        if (c == '"' || c == '\'' || c == '`') quote = c;
        else if (c == '[') quote = ']';
        else if (c == '(') depth++;
        else if (c == ')') depth--;
        else if (c == ',' && depth == 0) { parts.push_back(cur); cur.clear(); continue; }
        cur += c;
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

struct Schema {
    std::vector<std::string> cols;
    std::vector<std::string> pk;
    int rowidAlias = -1;
    bool withoutRowid = false;
};

Schema parseCreate(const std::string& sql) {
    Schema s;
    size_t open = sql.find('('), close = sql.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open) return s;
    s.withoutRowid = upper(sql.substr(close)).find("WITHOUT") != std::string::npos;
    for (auto& def : splitTop(sql.substr(open + 1, close - open - 1))) {
        std::string u = upper(def);
        std::string first = upper(unquote(def));
        size_t lead = u.find_first_not_of(" \t\r\n");
        bool quoted = lead != std::string::npos && strchr("\"`['", u[lead]);
        if (!quoted && (first == "CONSTRAINT" || first == "PRIMARY" || first == "UNIQUE" || first == "CHECK" || first == "FOREIGN")) {
            size_t pk = u.find("PRIMARY KEY");
            if (pk != std::string::npos) {
                size_t a = def.find('(', pk), b = def.find(')', pk);
                if (a != std::string::npos && b != std::string::npos)
                    for (auto& c : splitTop(def.substr(a + 1, b - a - 1))) s.pk.push_back(unquote(c));
            }
            continue;
        }
        std::string name = unquote(def);
        if (u.find("PRIMARY KEY") != std::string::npos) {
            s.pk.push_back(name);
            size_t after = u.find(upper(name)) + name.size();
            if (u.find("INTEGER", after) != std::string::npos && u.find("INTEGER", after) < u.find("PRIMARY KEY")) s.rowidAlias = int(s.cols.size());
        }
        s.cols.push_back(name);
    }
    if (s.withoutRowid) s.rowidAlias = -1;
    return s;
}

} // namespace

bool readSqlite(const std::vector<uint8_t>& db, const std::vector<uint8_t>& wal, std::vector<SqlTable>& out, std::string& err) {
    if (db.size() < 512 || memcmp(db.data(), "SQLite format 3", 16) != 0) { err = "Not a SQLite database"; return false; }
    Reader r(db, wal);
    r.ps = be16(&db[16]);
    if (r.ps == 1) r.ps = 65536;
    if (r.ps < 512 || (r.ps & (r.ps - 1))) { err = "Bad page size"; return false; }
    r.usable = r.ps - db[20];
    r.enc = be32(&db[56]);
    if (r.enc < 1 || r.enc > 3) r.enc = 1;
    r.loadWal();

    struct Obj { std::string name, sql; uint32_t root; };
    std::vector<Obj> tables;
    std::set<uint32_t> seen;
    r.walk(1, [&](int64_t, const std::vector<uint8_t>& p) {
        auto v = r.record(p);
        if (v.size() >= 5 && v[0] == "table" && v[1].rfind("sqlite_", 0) != 0)
            tables.push_back({v[1], v[4], uint32_t(strtoul(v[3].c_str(), nullptr, 10))});
    }, seen, 0);
    if (tables.empty() && seen.size() <= 1 && !r.page(1)) { err = "Database schema could not be read"; return false; }

    for (auto& t : tables) {
        Schema s = parseCreate(t.sql);
        SqlTable st;
        st.name = t.name;
        st.cols = s.cols;
        // a WITHOUT ROWID record holds the primary key columns first
        std::vector<int> order;
        if (s.withoutRowid) {
            for (auto& k : s.pk)
                for (size_t i = 0; i < s.cols.size(); i++)
                    if (upper(s.cols[i]) == upper(k)) order.push_back(int(i));
            for (size_t i = 0; i < s.cols.size(); i++)
                if (std::find(order.begin(), order.end(), int(i)) == order.end()) order.push_back(int(i));
        } else {
            for (size_t i = 0; i < s.cols.size(); i++) order.push_back(int(i));
        }
        std::set<uint32_t> tseen;
        r.walk(t.root, [&](int64_t rowid, const std::vector<uint8_t>& p) {
            auto v = r.record(p);
            std::vector<std::string> row(st.cols.size());
            for (size_t i = 0; i < v.size() && i < order.size(); i++) row[order[i]] = v[i];
            if (s.rowidAlias >= 0 && row[s.rowidAlias].empty()) row[s.rowidAlias] = std::to_string(rowid);
            st.rows.push_back(std::move(row));
        }, tseen, 0);
        out.push_back(std::move(st));
    }
    return true;
}

} // namespace amc
