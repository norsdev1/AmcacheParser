// Windows side: reading the live Amcache files, signature checks.
#pragma once
#ifndef UNICODE
#define UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <string>
#include <vector>
#include "../core/amcache.hpp"

std::wstring widen(const std::string& s);
std::string narrow(const std::wstring& s);

// acquire.cpp
std::wstring defaultAmcacheFolder();                       // %SystemRoot%\AppCompat\Programs
// path: Amcache.hve, a .db in its folder, or the folder itself. Locked files are read from the volume's clusters.
bool loadSource(const std::wstring& path, amc::Source& src, std::vector<std::string>& notes, std::string& err);

// verify.cpp
struct FileCheck {
    bool onDisk = false, modified = false;                  // modified: not the file Amcache recorded
    uint64_t lastModified = 0;                              // FILETIME, 0 if not on disk
    std::string signature, signer;                          // signature: Signed, Unsigned, Invalid, No access, No file
};
std::wstring resolvePath(const std::string& amcachePath);   // env vars, \SystemRoot\, \??\ ...
FileCheck checkFile(const std::wstring& path, const amc::Entry& recorded);
