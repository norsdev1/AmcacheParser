// Core checks on two sample hives; the expected counts belong to those samples.
// g++ -std=c++17 tests/selftest.cpp src/core/*.cpp -o selftest && ./selftest <win10 dir> <2012r2 dir> [folder with InventoryApplicationFile.db and InventoryDriverBinary.db]
#include "../src/core/amcache.hpp"
#include "../src/core/hive.hpp"
#include <cstring>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <new>
using namespace amc;

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static std::vector<uint8_t> rd(const std::string& p) { std::ifstream f(p, std::ios::binary); return {std::istreambuf_iterator<char>(f), {}}; }
static Parsed load(const std::string& d, bool logs = true) {
    Source s; Parsed p; std::string err;
    s.hive = rd(d + "/Amcache.hve");
    if (logs) s.logs = {rd(d + "/Amcache.hve.LOG1"), rd(d + "/Amcache.hve.LOG2")};
    CHECK(parseAmcache(s, p, err));
    return p;
}
template <class F> static long count(const Parsed& p, F f) { return std::count_if(p.files.begin(), p.files.end(), f); }

int main(int argc, char** argv) {
    if (argc < 3) { printf("usage: selftest <win10 dir> <2012r2 dir> [db dir]\n"); return 2; }
    Parsed n = load(argv[1]);
    CHECK(n.notes.empty());
    CHECK(count(n, [](const Entry& e) { return !e.recovered; }) == 124);
    CHECK(count(n, [](const Entry& e) { return !e.recovered && !e.program.empty(); }) == 104);
    CHECK(count(n, [](const Entry& e) { return e.sha1 == "57b7fc9bf59cf09a9c19ad0ce0a159746554d682" && e.size == 3060072 && e.recorded == 132914151962565599ULL; }) == 1);
    CHECK(!load(argv[1], false).notes.empty());      // dirty without logs: readable, with a note
    Parsed o = load(argv[2]);
    CHECK(count(o, [](const Entry& e) { return !e.recovered; }) == 136);
    CHECK(count(o, [](const Entry& e) { return !e.recovered && e.program.empty(); }) == 2);
    {                                                // delete one key the way Windows does: out of the list, cells freed
        Source src; Parsed p; std::string err;
        src.hive = rd(std::string(argv[2]) + "/Amcache.hve");
        std::vector<uint8_t> half;
        Hive h;
        CHECK(h.load(src.hive, err));
        for (uint32_t v : h.subkeys(h.find("Root\\File"))) {
            auto keys = h.subkeys(v);
            if (keys.size() < 2) continue;
            uint32_t off = keys.back(), list;
            int32_t size;
            memcpy(&list, &src.hive[4096 + v + 4 + 28], 4);      // subkey list of the volume key
            uint8_t* l = &src.hive[4096 + list + 4];
            CHECK(l[0] == 'l' && l[2] + l[3] * 256 == int(keys.size()));
            l[2]--;
            auto u32 = [&](uint32_t o) { uint32_t x; memcpy(&x, &src.hive[4096 + o], 4); return x; };
            auto release = [&](uint32_t o) { memcpy(&size, &src.hive[4096 + o], 4); if (size < 0) size = -size; memcpy(&src.hive[4096 + o], &size, 4); };
            uint32_t values = u32(off + 4 + 40);
            for (uint32_t i = 0; i < u32(off + 4 + 36); i++) {
                uint32_t vk = u32(values + 4 + i * 4);
                if (!(u32(vk + 4 + 4) & 0x80000000u)) release(u32(vk + 4 + 8));
                release(vk);
            }
            release(off);
            half = src.hive;                                 // its value list is still in use, as if taken by another key
            release(values);
            break;
        }
        CHECK(parseAmcache(src, p, err));
        CHECK(count(p, [](const Entry& e) { return e.recovered && !e.path.empty() && e.sha1.size() == 40; }) == 1);
        CHECK(count(p, [](const Entry& e) { return !e.recovered; }) == 135);
        Source reusedSrc; Parsed q;
        reusedSrc.hive = half;
        CHECK(parseAmcache(reusedSrc, q, err) && count(q, [](const Entry& e) { return e.recovered; }) == 0);   // not trusted, not shown
        if (argc > 4) std::ofstream(argv[4], std::ios::binary).write((const char*)src.hive.data(), std::streamsize(src.hive.size()));
    }
    CHECK(normalizeSha1("0000238912B70C90D73028C2A01763C642E5A456BEEF") == "238912b70c90d73028c2a01763c642e5a456beef");
    CHECK(isRenamed("chrome.exe", "loader.exe") && !isRenamed("Loader (2).exe", "loader.exe") && !isRenamed("cmd.exe", "Cmd.Exe.MUI"));
    CHECK(!isRenamed("a.exe", "") && !isRenamed("tool - Copy (3).exe", "tool") && isRenamed("(2).exe", "x.exe"));
    if (argc > 3) {                                  // two copies of one row: the newest is kept
        Source s; Parsed p; std::string err;
        s.dbs.push_back({"InventoryApplicationFile", rd(std::string(argv[3]) + "/InventoryApplicationFile.db"), {}});
        s.dbs.push_back({"InventoryDriverBinary", rd(std::string(argv[3]) + "/InventoryDriverBinary.db"), {}});
        CHECK(parseAmcache(s, p, err) && p.files.size() == 2 && p.files[0].path == "c:\\x\\a2.exe" && !p.files[0].driver);
        CHECK(p.files.size() == 2 && p.files[1].driver && p.files[1].path == "c:\\t\\drv.sys" && p.files[1].name == "drv.sys" && p.files[1].sha1.size() == 40);
    }
    // damaged input must never crash: build with -fsanitize=address,undefined to see bad reads
    unsigned seed = 1;
    auto rnd = [&] { return seed = seed * 1664525u + 1013904223u; };
    auto damage = [&](std::vector<uint8_t> b) {
        if (rnd() % 4 == 0) b.resize(rnd() % (b.size() + 1));
        for (int n = rnd() % 40; n > 0 && !b.empty(); n--) b[rnd() % b.size()] = uint8_t(rnd() >> 24);
        return b;
    };
    std::vector<uint8_t> hive = rd(std::string(argv[1]) + "/Amcache.hve"), log = rd(std::string(argv[1]) + "/Amcache.hve.LOG1");
    std::vector<uint8_t> old = rd(std::string(argv[2]) + "/Amcache.hve"), db = argc > 3 ? rd(std::string(argv[3]) + "/InventoryApplicationFile.db") : hive;
    for (int i = 0; i < 400; i++) {
        Source s; Parsed p; std::string err;
        s.hive = damage(i % 2 ? hive : old);
        s.logs = {damage(log)};
        s.dbs.push_back({"InventoryApplicationFile", damage(db), damage(db)});
        try { parseAmcache(s, p, err); } catch (const std::bad_alloc&) {}
    }
    printf(fails ? "%d checks failed\n" : "all checks passed\n", fails);
    return fails != 0;
}
