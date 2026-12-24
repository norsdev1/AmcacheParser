#include "hive.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>

namespace amc {

static uint16_t u16(const uint8_t* p) { return uint16_t(p[0] | p[1] << 8); }
static uint32_t u32(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }
static uint64_t u64(const uint8_t* p) { return u32(p) | uint64_t(u32(p + 4)) << 32; }

static const uint32_t kBase = 4096;      // the base block comes before the hive bins
static const uint32_t kBigSegment = 16344;

std::string utf16ToUtf8(const uint8_t* p, size_t bytes) {
    std::string s;
    s.reserve(bytes / 2);
    for (size_t i = 0; i + 1 < bytes; i += 2) {
        uint32_t c = u16(p + i);
        if (c >= 0xD800 && c < 0xDC00 && i + 3 < bytes) {
            uint32_t d = u16(p + i + 2);
            if (d >= 0xDC00 && d < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); i += 2; }
        }
        if (c < 0x80) s += char(c);
        else if (c < 0x800) { s += char(0xC0 | c >> 6); s += char(0x80 | (c & 63)); }
        else if (c < 0x10000) { s += char(0xE0 | c >> 12); s += char(0x80 | (c >> 6 & 63)); s += char(0x80 | (c & 63)); }
        else { s += char(0xF0 | c >> 18); s += char(0x80 | (c >> 12 & 63)); s += char(0x80 | (c >> 6 & 63)); s += char(0x80 | (c & 63)); }
    }
    return s;
}

static std::string latin1ToUtf8(const uint8_t* p, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (c < 0x80) s += char(c);
        else { s += char(0xC0 | c >> 6); s += char(0x80 | (c & 63)); }
    }
    return s;
}

std::string filetimeText(uint64_t ft) {
    if (ft == 0) return "";
    int64_t secs = int64_t(ft / 10000000ULL) - 11644473600LL;
    if (secs < 0 || secs > 253402300799LL) return "";
    int64_t days = secs / 86400, rem = secs % 86400;
    // civil date from days since 1970-01-01
    int64_t z = days + 719468, era = z / 146097, doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    char buf[32];
    snprintf(buf, sizeof buf, "%04d-%02d-%02d %02d:%02d:%02d", int(y), int(m), int(d), int(rem / 3600), int(rem / 60 % 60), int(rem % 60));
    return buf;
}

std::string HiveValue::text() const {
    const uint8_t* p = data.data();
    size_t n = data.size();
    switch (type) {
    case 1: case 2: {
        size_t len = 0;
        while (len + 1 < n && (p[len] || p[len + 1])) len += 2;
        return utf16ToUtf8(p, len);
    }
    case 7: {
        std::string out, cur = utf16ToUtf8(p, n);
        size_t start = 0;
        for (size_t i = 0; i <= cur.size(); i++)
            if (i == cur.size() || cur[i] == 0) {
                if (i > start) { if (!out.empty()) out += " | "; out += cur.substr(start, i - start); }
                start = i + 1;
            }
        return out;
    }
    case 4: if (n >= 4) return std::to_string(u32(p)); break;
    case 11: if (n >= 8) return std::to_string(u64(p)); break;
    }
    static const char* hx = "0123456789ABCDEF";
    std::string s;
    for (size_t i = 0; i < n; i++) { s += hx[p[i] >> 4]; s += hx[p[i] & 15]; }
    return s;
}

static uint64_t marvin32(const uint8_t* data, size_t len, uint64_t seed) {
    uint32_t lo = uint32_t(seed), hi = uint32_t(seed >> 32);
    auto rotl = [](uint32_t v, int r) { return (v << r) | (v >> (32 - r)); };
    auto mix = [&] {
        hi ^= lo; lo = rotl(lo, 20); lo += hi; hi = rotl(hi, 9);
        hi ^= lo; lo = rotl(lo, 27); lo += hi; hi = rotl(hi, 19);
    };
    size_t i = 0;
    for (; i + 4 <= len; i += 4) { lo += u32(data + i); mix(); }
    uint32_t fin = 0x80;
    switch (len - i) {
    case 1: fin = 0x8000u | data[i]; break;
    case 2: fin = 0x800000u | u16(data + i); break;
    case 3: fin = 0x80000000u | uint32_t(data[i + 2]) << 16 | u16(data + i); break;
    }
    lo += fin; mix(); mix();
    return uint64_t(hi) << 32 | lo;
}

bool Hive::load(std::vector<uint8_t> file, std::string& err) {
    if (file.size() < kBase || memcmp(file.data(), "regf", 4) != 0) { err = "Not a registry hive (missing regf signature)"; return false; }
    f_ = std::move(file);
    seq1_ = u32(&f_[4]);
    seq2_ = u32(&f_[8]);
    minor_ = u32(&f_[24]);
    root_ = u32(&f_[36]);
    binsSize_ = u32(&f_[40]);
    if (binsSize_ == 0 || kBase + uint64_t(binsSize_) > f_.size()) binsSize_ = uint32_t(f_.size() - kBase);
    HiveKey k;
    if (!key(root_, k)) { err = "Root key could not be read"; return false; }
    return true;
}

int Hive::applyLogs(const std::vector<std::vector<uint8_t>>& logs, std::string& msg) {
    struct Entry { uint32_t seq; const uint8_t* p; uint32_t size; };
    std::vector<Entry> entries;
    const uint64_t seed = 0x82EF4D887A4E55C5ULL;
    for (auto& log : logs) {
        if (log.size() < 512 || memcmp(log.data(), "regf", 4) != 0) continue;
        bool first = true;
        uint32_t prev = 0;
        for (size_t pos = 512; pos + 40 <= log.size();) {
            const uint8_t* e = &log[pos];
            uint32_t size = u32(e + 4);
            if (memcmp(e, "HvLE", 4) != 0 || size < 40 || size % 512 || pos + size > log.size()) break;
            if (marvin32(e, 32, seed) != u64(e + 32) || marvin32(e + 40, size - 40, seed) != u64(e + 24)) break;
            uint32_t seq = u32(e + 12);
            if (!first && seq != prev + 1) break;      // older leftovers follow the current run
            first = false;
            prev = seq;
            entries.push_back({seq, e, size});
            pos += size;
        }
    }
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) { return a.seq < b.seq; });
    int applied = 0;
    uint32_t want = seq2_;
    for (auto& en : entries) {
        if (en.seq < want) continue;
        if (en.seq != want && applied) break;      // a gap ends the replay
        const uint8_t* e = en.p;
        uint32_t bins = u32(e + 16), count = u32(e + 20);
        if (40 + uint64_t(count) * 8 > en.size) break;
        if (kBase + uint64_t(bins) > f_.size()) f_.resize(kBase + size_t(bins));
        uint64_t data = 40 + uint64_t(count) * 8;
        bool ok = true;
        for (uint32_t i = 0; i < count; i++) {
            uint32_t off = u32(e + 40 + i * 8), sz = u32(e + 44 + i * 8);
            if (data + sz > en.size || kBase + uint64_t(off) + sz > f_.size()) { ok = false; break; }
            memcpy(&f_[kBase + off], e + data, sz);
            data += sz;
        }
        if (!ok) break;
        binsSize_ = bins;
        want = en.seq + 1;
        applied++;
    }
    if (applied) {
        seq1_ = seq2_ = want;
        f_.resize(kBase + size_t(binsSize_));
        msg = "Applied " + std::to_string(applied) + " transaction log entries";
    } else {
        msg = entries.empty() ? "No usable transaction log entries" : "Transaction log entries did not match the hive";
    }
    return applied;
}

const uint8_t* Hive::cell(uint32_t off, int32_t* size) const {
    uint64_t pos = uint64_t(kBase) + off;
    if (off == 0xFFFFFFFF || pos + 8 > f_.size() || off >= binsSize_) return nullptr;
    int32_t s = int32_t(u32(&f_[pos]));
    if (size) *size = s;
    return &f_[pos + 4];
}

static size_t cellAvail(int32_t raw, uint64_t pos, size_t total) {
    uint64_t sz = raw < 0 ? uint64_t(-int64_t(raw)) : uint64_t(raw);
    if (sz < 4) return 0;
    return size_t(std::min<uint64_t>(sz - 4, total - pos - 4));
}

bool Hive::parseNk(const uint8_t* p, size_t avail, HiveKey& out) const {
    if (avail < 76 || p[0] != 'n' || p[1] != 'k') return false;
    uint16_t nameLen = u16(p + 72);
    if (76 + size_t(nameLen) > avail) return false;
    out.lastWrite = u64(p + 4);
    out.parent = u32(p + 16);
    out.name = (u16(p + 2) & 0x20) ? latin1ToUtf8(p + 76, nameLen) : utf16ToUtf8(p + 76, nameLen);
    return true;
}

bool Hive::key(uint32_t off, HiveKey& out) const {
    int32_t raw;
    const uint8_t* p = cell(off, &raw);
    if (!p) return false;
    out.offset = off;
    out.deleted = false;
    return parseNk(p, cellAvail(raw, kBase + uint64_t(off), f_.size()), out);
}

void Hive::listInto(uint32_t listOff, std::vector<uint32_t>& out, int depth) const {
    int32_t raw;
    const uint8_t* p = cell(listOff, &raw);
    if (!p || depth > 4) return;
    size_t avail = cellAvail(raw, kBase + uint64_t(listOff), f_.size());
    if (avail < 4) return;
    uint16_t n = u16(p + 2);
    if ((p[0] == 'l' && (p[1] == 'f' || p[1] == 'h'))) {
        for (size_t i = 0; i < n && 4 + i * 8 + 4 <= avail; i++) out.push_back(u32(p + 4 + i * 8));
    } else if (p[0] == 'l' && p[1] == 'i') {
        for (size_t i = 0; i < n && 4 + i * 4 + 4 <= avail; i++) out.push_back(u32(p + 4 + i * 4));
    } else if (p[0] == 'r' && p[1] == 'i') {
        for (size_t i = 0; i < n && 4 + i * 4 + 4 <= avail; i++) listInto(u32(p + 4 + i * 4), out, depth + 1);
    }
}

std::vector<uint32_t> Hive::subkeys(uint32_t off) const {
    std::vector<uint32_t> out;
    HiveKey k;
    const uint8_t* p = cell(off);
    if (!key(off, k)) return out;            // also proves the whole key record is inside the file
    if (u32(p + 20)) listInto(u32(p + 28), out, 0);
    return out;
}

bool Hive::readData(uint32_t off, uint32_t size, std::vector<uint8_t>& out) const {
    int32_t raw;
    const uint8_t* p = cell(off, &raw);
    if (!p) return false;
    size_t avail = cellAvail(raw, kBase + uint64_t(off), f_.size());
    if (size > kBigSegment && minor_ >= 4 && avail >= 8 && p[0] == 'd' && p[1] == 'b') {
        uint16_t segs = u16(p + 2);
        int32_t lraw;
        const uint8_t* list = cell(u32(p + 4), &lraw);
        if (!list) return false;
        size_t lavail = cellAvail(lraw, kBase + uint64_t(u32(p + 4)), f_.size());
        for (size_t i = 0; i < segs && i * 4 + 4 <= lavail && out.size() < size; i++) {
            int32_t sraw;
            uint32_t so = u32(list + i * 4);
            const uint8_t* s = cell(so, &sraw);
            if (!s) return false;
            size_t take = std::min<size_t>({size_t(size) - out.size(), size_t(kBigSegment), cellAvail(sraw, kBase + uint64_t(so), f_.size())});
            out.insert(out.end(), s, s + take);
        }
        return true;
    }
    out.assign(p, p + std::min<size_t>(size, avail));
    return true;
}

std::vector<HiveValue> Hive::values(uint32_t off) const {
    std::vector<HiveValue> out;
    int32_t kraw;
    HiveKey hk;
    const uint8_t* k = cell(off, &kraw);
    if (!k || !parseNk(k, cellAvail(kraw, kBase + uint64_t(off), f_.size()), hk)) return out;
    bool deleted = !reused(off, true);                      // the key itself lies in free space
    uint32_t count = u32(k + 36);
    int32_t lraw;
    const uint8_t* list = cell(u32(k + 40), &lraw);
    if (!list || count == 0 || reused(u32(k + 40), deleted)) return out;
    size_t lavail = cellAvail(lraw, kBase + uint64_t(u32(k + 40)), f_.size());
    for (uint32_t i = 0; i < count && i * 4 + 4 <= lavail; i++) {
        uint32_t vo = u32(list + i * 4);
        int32_t vraw;
        const uint8_t* v = cell(vo, &vraw);
        size_t vavail = v ? cellAvail(vraw, kBase + uint64_t(vo), f_.size()) : 0;
        if (!v || vavail < 20 || v[0] != 'v' || v[1] != 'k' || reused(vo, deleted)) continue;
        uint16_t nameLen = u16(v + 2);
        if (20 + size_t(nameLen) > vavail) continue;
        HiveValue hv;
        hv.name = (u16(v + 16) & 1) ? latin1ToUtf8(v + 20, nameLen) : utf16ToUtf8(v + 20, nameLen);
        hv.type = u32(v + 12);
        uint32_t size = u32(v + 4);
        if (size & 0x80000000u) {
            size &= 0x7FFFFFFF;
            hv.data.assign(v + 8, v + 8 + std::min<uint32_t>(size, 4));
        } else if (size) {
            if (reused(u32(v + 8), deleted)) continue;
            readData(u32(v + 8), size, hv.data);
        }
        out.push_back(std::move(hv));
    }
    return out;
}

static bool ieq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

uint32_t Hive::find(const std::string& path) const {
    uint32_t cur = root_;
    HiveKey k;
    for (size_t start = 0; start < path.size();) {
        size_t end = path.find('\\', start);
        if (end == std::string::npos) end = path.size();
        std::string part = path.substr(start, end - start);
        uint32_t next = 0;
        for (uint32_t sk : subkeys(cur))
            if (key(sk, k) && ieq(k.name, part)) { next = sk; break; }
        if (!next) return 0;
        cur = next;
        start = end + 1;
    }
    return cur;
}

bool Hive::reused(uint32_t off, bool deleted) const {
    if (!deleted) return false;
    auto it = free_.upper_bound(off);
    return it == free_.begin() || off >= std::prev(it)->second;
}

std::vector<HiveKey> Hive::deletedKeys() {
    free_.clear();
    std::vector<HiveKey> out;
    uint64_t end = std::min<uint64_t>(uint64_t(kBase) + binsSize_, f_.size());
    for (uint64_t bin = kBase; bin + 32 <= end;) {
        if (memcmp(&f_[bin], "hbin", 4) != 0) break;
        uint32_t binSize = u32(&f_[bin + 8]);
        if (binSize < 4096 || bin + binSize > end) break;
        for (uint64_t c = bin + 32; c + 4 <= bin + binSize;) {
            int32_t raw = int32_t(u32(&f_[c]));
            if (raw == 0) break;
            uint64_t sz = raw < 0 ? uint64_t(-int64_t(raw)) : uint64_t(raw);
            if (raw > 0) free_[uint32_t(c - kBase)] = uint32_t(c - kBase + sz);
            if (raw > 0 && sz >= 80) {
                HiveKey k;
                if (parseNk(&f_[c + 4], size_t(std::min<uint64_t>(sz - 4, end - c - 4)), k)) {
                    k.offset = uint32_t(c - kBase);
                    k.deleted = true;
                    out.push_back(std::move(k));
                }
            }
            c += sz < 8 ? 8 : sz;
        }
        bin += binSize;
    }
    return out;
}

} // namespace amc
