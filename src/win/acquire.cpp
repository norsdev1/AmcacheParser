#include "win.hpp"
#include <winioctl.h>
#include <malloc.h>
#include <cstring>
#include <algorithm>
#include <memory>

std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), &w[0], n);
    return w;
}

std::string narrow(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

static std::string lastError() {
    wchar_t buf[512] = {};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, GetLastError(), 0, buf, 511, nullptr);
    std::string s = narrow(buf);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == '.')) s.pop_back();
    return s;
}

std::wstring defaultAmcacheFolder() {
    wchar_t win[MAX_PATH] = L"C:\\Windows";
    GetWindowsDirectoryW(win, MAX_PATH);
    return std::wstring(win) + L"\\AppCompat\\Programs";
}

static bool enablePrivilege(const wchar_t* name) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, nullptr, nullptr) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static bool readShared(const std::wstring& path, std::vector<uint8_t>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size;
    bool ok = GetFileSizeEx(h, &size) && size.QuadPart < (1LL << 31);
    if (ok) {
        out.resize(size_t(size.QuadPart));
        size_t got = 0;
        while (ok && got < out.size()) {
            DWORD n = 0;
            ok = ReadFile(h, out.data() + got, DWORD(std::min<size_t>(out.size() - got, 1 << 24)), &n, nullptr) && n;
            got += n;
        }
    }
    CloseHandle(h);
    return ok;
}

// A file held open by the system (the loaded hive) can still be opened for its attributes, which is enough to ask
// NTFS where its clusters are; those are then read from the volume.
static bool readRaw(const std::wstring& path, std::vector<uint8_t>& out, std::string& err) {
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) { err = lastError(); return false; }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(h, &size) || size.QuadPart >= (1LL << 31)) { err = "file size not available"; CloseHandle(h); return false; }
    struct Run { LONGLONG vcn, count, lcn; };
    std::vector<Run> runs;
    STARTING_VCN_INPUT_BUFFER in = {};
    std::vector<uint8_t> buf(64 * 1024);
    for (;;) {
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, FSCTL_GET_RETRIEVAL_POINTERS, &in, sizeof in, buf.data(), DWORD(buf.size()), &ret, nullptr);
        DWORD e = ok ? 0 : GetLastError();
        if (!ok && e != ERROR_MORE_DATA) {
            if (e == ERROR_HANDLE_EOF) break;
            err = "cluster map not available (" + lastError() + ")";
            CloseHandle(h);
            return false;
        }
        auto* rp = reinterpret_cast<RETRIEVAL_POINTERS_BUFFER*>(buf.data());
        LONGLONG vcn = rp->StartingVcn.QuadPart;
        for (DWORD i = 0; i < rp->ExtentCount; i++) {
            runs.push_back({vcn, rp->Extents[i].NextVcn.QuadPart - vcn, rp->Extents[i].Lcn.QuadPart});
            vcn = rp->Extents[i].NextVcn.QuadPart;
        }
        if (ok || rp->ExtentCount == 0) break;
        in.StartingVcn.QuadPart = vcn;
    }
    CloseHandle(h);
    if (runs.empty() && size.QuadPart) { err = "file has no clusters of its own"; return false; }   // tiny files live inside the MFT

    wchar_t mount[MAX_PATH], volName[MAX_PATH];
    if (!GetVolumePathNameW(path.c_str(), mount, MAX_PATH) || !GetVolumeNameForVolumeMountPointW(mount, volName, MAX_PATH)) {
        err = "volume not found (" + lastError() + ")";
        return false;
    }
    DWORD spc, bps, fc, tc;
    if (!GetDiskFreeSpaceW(mount, &spc, &bps, &fc, &tc)) { err = lastError(); return false; }
    const LONGLONG cluster = LONGLONG(spc) * bps;
    std::wstring dev = volName;
    if (!dev.empty() && dev.back() == L'\\') dev.pop_back();      // \\?\Volume{...}
    HANDLE vol = CreateFileW(dev.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (vol == INVALID_HANDLE_VALUE) { err = "volume could not be opened (" + lastError() + ")"; return false; }

    out.assign(size_t(size.QuadPart), 0);
    const size_t chunk = 4 << 20;
    std::unique_ptr<uint8_t, decltype(&_aligned_free)> tmp((uint8_t*)_aligned_malloc(chunk, 4096), &_aligned_free);
    bool ok = tmp != nullptr;
    if (!ok) err = "out of memory";
    for (auto& r : runs) {
        if (r.lcn < 0) continue;                                     // sparse: zeros
        for (LONGLONG done = 0; ok && done < r.count * cluster;) {
            LONGLONG fileOff = r.vcn * cluster + done;
            if (fileOff >= size.QuadPart) break;
            DWORD want = DWORD(std::min<LONGLONG>(chunk, r.count * cluster - done));
            LARGE_INTEGER pos;
            pos.QuadPart = r.lcn * cluster + done;
            DWORD got = 0;
            ok = SetFilePointerEx(vol, pos, nullptr, FILE_BEGIN) && ReadFile(vol, tmp.get(), want, &got, nullptr) && got == want;
            if (!ok) { err = "volume read failed (" + lastError() + ")"; break; }
            size_t copy = size_t(std::min<LONGLONG>(want, size.QuadPart - fileOff));
            memcpy(out.data() + fileOff, tmp.get(), copy);
            done += want;
        }
        if (!ok) break;
    }
    CloseHandle(vol);
    return ok;
}

static bool readAny(const std::wstring& path, std::vector<uint8_t>& out, std::string& err) {
    if (readShared(path, out)) return true;
    DWORD e = GetLastError();
    std::string why;
    if (readRaw(path, out, why)) return true;
    SetLastError(e);
    err = lastError() + (why.empty() ? "" : "; " + why);
    return false;
}

static bool exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

static std::wstring lowerW(std::wstring s) { for (auto& c : s) c = towlower(c); return s; }

bool loadSource(const std::wstring& pathIn, amc::Source& src, std::vector<std::string>& notes, std::string& err) {
    enablePrivilege(L"SeBackupPrivilege");
    wchar_t full[MAX_PATH * 2];             // a bare file name has no folder to look for the logs in
    DWORD n = GetFullPathNameW(pathIn.c_str(), MAX_PATH * 2, full, nullptr);
    std::wstring path = n && n < MAX_PATH * 2 ? full : pathIn;
    while (path.size() > 3 && (path.back() == L'\\' || path.back() == L'/')) path.pop_back();
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) { err = "Not found: " + narrow(path); return false; }
    std::wstring dir, hive;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        dir = path;
        hive = dir + L"\\Amcache.hve";
    } else {
        dir = path.substr(0, path.find_last_of(L"\\/"));
        std::wstring low = lowerW(path);
        hive = low.size() > 3 && low.compare(low.size() - 3, 3, L".db") == 0 ? dir + L"\\Amcache.hve" : path;
    }

    if (exists(hive)) {
        std::string e;
        if (!readAny(hive, src.hive, e)) { err = "Amcache.hve could not be read: " + e; return false; }
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileW((hive + L".LOG*").c_str(), &fd);
        if (f != INVALID_HANDLE_VALUE) {
            do {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.nFileSizeLow == 0 && fd.nFileSizeHigh == 0)) continue;
                std::vector<uint8_t> log;
                std::string le;
                if (readAny(dir + L"\\" + fd.cFileName, log, le)) src.logs.push_back(std::move(log));
                else notes.push_back(narrow(fd.cFileName) + " could not be read: " + le);
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
    }

    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((dir + L"\\*.db").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::wstring name = fd.cFileName;
            amc::Database d;
            d.name = narrow(name.substr(0, name.size() - 3));
            if (_stricmp(d.name.c_str(), "InventoryApplicationFile") && _stricmp(d.name.c_str(), "InventoryApplication") &&
                _stricmp(d.name.c_str(), "InventoryDriverBinary")) continue;
            std::string e;
            if (!readAny(dir + L"\\" + name, d.db, e)) { notes.push_back(narrow(name) + " could not be read: " + e); continue; }
            if (d.db.empty()) continue;
            std::wstring wal = dir + L"\\" + name + L"-wal";
            if (exists(wal) && !readAny(wal, d.wal, e)) notes.push_back(narrow(name) + "-wal could not be read, newest changes may be missing: " + e);
            src.dbs.push_back(std::move(d));
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }

    if (src.hive.empty() && src.dbs.empty()) { err = "No Amcache.hve or Inventory databases in " + narrow(dir); return false; }
    return true;
}
