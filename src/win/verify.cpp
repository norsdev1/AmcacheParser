#include "win.hpp"
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>
#include <algorithm>
#include <cstdio>
#include <vector>

std::wstring resolvePath(const std::string& p8) {
    std::wstring p = widen(p8);
    if (p.empty()) return p;
    auto starts = [&](const wchar_t* pre) { size_t n = wcslen(pre); return p.size() >= n && _wcsnicmp(p.c_str(), pre, n) == 0; };
    wchar_t win[MAX_PATH] = L"C:\\Windows";
    GetWindowsDirectoryW(win, MAX_PATH);
    if (starts(L"\\??\\")) p = p.substr(4);
    else if (starts(L"\\\\?\\")) p = p.substr(4);
    if (starts(L"\\SystemRoot\\")) p = std::wstring(win) + p.substr(11);
    else if (starts(L"system32\\")) p = std::wstring(win) + L"\\" + p;
    if (p.find(L'%') != std::wstring::npos) {
        wchar_t buf[MAX_PATH * 2];
        DWORD n = ExpandEnvironmentStringsW(p.c_str(), buf, MAX_PATH * 2);
        if (n && n <= MAX_PATH * 2) p = buf;
    }
    return p;
}

static std::string signerName(HANDLE state) {
    CRYPT_PROVIDER_DATA* pd = WTHelperProvDataFromStateData(state);
    if (!pd) return "";
    CRYPT_PROVIDER_SGNR* sg = WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    if (!sg) return "";
    CRYPT_PROVIDER_CERT* pc = WTHelperGetProvCertFromChain(sg, 0);
    if (!pc || !pc->pCert) return "";
    wchar_t name[256] = {};
    CertGetNameStringW(pc->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256);
    return narrow(name);
}

// Runs WinVerifyTrust on prepared data; returns the trust result and fills the signer on success.
static LONG verify(WINTRUST_DATA& wd, std::string& signer) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    if (r == ERROR_SUCCESS || r == CERT_E_EXPIRED) signer = signerName(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return r;
}

// The SHA256-capable catalog functions are looked up at run time: not every import library has them.
using AcquireFn = BOOL(WINAPI*)(HCATADMIN*, const GUID*, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
using HashFn = BOOL(WINAPI*)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);

static bool catalogSigned(const std::wstring& path, HANDLE file, std::string& signer) {
    static const GUID driverAction = DRIVER_ACTION_VERIFY;
    static HMODULE wt = LoadLibraryW(L"wintrust.dll");
    static auto acquire2 = (AcquireFn)(void*)GetProcAddress(wt, "CryptCATAdminAcquireContext2");
    static auto hash2 = (HashFn)(void*)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle2");
    if (!acquire2 || !hash2) return false;
    HCATADMIN admin = nullptr;
    // SHA256 catalogs first (Windows 10/11), then SHA1 ones
    for (const wchar_t* alg : {L"SHA256", (const wchar_t*)nullptr}) {
        if (!acquire2(&admin, &driverAction, alg, nullptr, 0)) continue;
        BYTE hash[64];
        DWORD hashLen = sizeof hash;
        SetFilePointer(file, 0, nullptr, FILE_BEGIN);
        bool found = false;
        if (hash2(admin, file, &hashLen, hash, 0)) {
            HCATINFO cat = CryptCATAdminEnumCatalogFromHash(admin, hash, hashLen, 0, nullptr);
            if (cat) {
                CATALOG_INFO ci = {};
                ci.cbStruct = sizeof ci;
                if (CryptCATCatalogInfoFromContext(cat, &ci, 0)) {
                    wchar_t tag[129] = {};
                    for (DWORD i = 0; i < hashLen && i < 64; i++) swprintf(tag + i * 2, 3, L"%02X", hash[i]);
                    WINTRUST_CATALOG_INFO wc = {};
                    wc.cbStruct = sizeof wc;
                    wc.pcwszCatalogFilePath = ci.wszCatalogFile;
                    wc.pcwszMemberFilePath = path.c_str();
                    wc.pcwszMemberTag = tag;
                    wc.hMemberFile = file;
                    wc.pbCalculatedFileHash = hash;
                    wc.cbCalculatedFileHash = hashLen;
                    wc.hCatAdmin = admin;
                    WINTRUST_DATA wd = {};
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.pCatalog = &wc;
                    found = verify(wd, signer) == ERROR_SUCCESS;
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        if (found) return true;
    }
    return false;
}

// Amcache hashes only the first 31457280 bytes of a file.
static std::string amcacheSha1(HANDLE file) {
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    std::string out;
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash)) {
        std::vector<BYTE> buf(1 << 20);
        DWORD left = 31457280, got = 0;
        bool ok = SetFilePointer(file, 0, nullptr, FILE_BEGIN) != INVALID_SET_FILE_POINTER;
        while (ok && left) {
            ok = ReadFile(file, buf.data(), std::min<DWORD>(left, DWORD(buf.size())), &got, nullptr) && CryptHashData(hash, buf.data(), got, 0);
            if (!got) break;
            left -= got;
        }
        BYTE h[20];
        DWORD n = sizeof h;
        if (ok && CryptGetHashParam(hash, HP_HASHVAL, h, &n, 0))
            for (BYTE b : h) { char t[3]; snprintf(t, sizeof t, "%02x", b); out += t; }
    }
    if (hash) CryptDestroyHash(hash);
    if (prov) CryptReleaseContext(prov, 0);
    return out;
}

FileCheck checkFile(const std::wstring& path, const amc::Entry& rec) {
    FileCheck fc;
    WIN32_FILE_ATTRIBUTE_DATA ad = {};
    if (path.empty()) { fc.signature = "No file"; return fc; }
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &ad)) {
        DWORD e = GetLastError();
        fc.onDisk = e == ERROR_ACCESS_DENIED || e == ERROR_SHARING_VIOLATION;
        fc.signature = fc.onDisk ? "No access" : "No file";
        return fc;
    }
    fc.onDisk = true;
    fc.lastModified = uint64_t(ad.ftLastWriteTime.dwHighDateTime) << 32 | ad.ftLastWriteTime.dwLowDateTime;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) { fc.signature = "No access"; return fc; }
    if (!rec.sha1.empty()) {
        std::string now = amcacheSha1(file);
        fc.modified = !now.empty() && now != rec.sha1;
    } else if (rec.size) {
        fc.modified = rec.size != (uint64_t(ad.nFileSizeHigh) << 32 | ad.nFileSizeLow);
    }
    SetFilePointer(file, 0, nullptr, FILE_BEGIN);
    WINTRUST_FILE_INFO fi = {};
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = path.c_str();
    fi.hFile = file;
    WINTRUST_DATA wd = {};
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    LONG r = verify(wd, fc.signer);
    if (r == ERROR_SUCCESS) fc.signature = "Signed";
    else if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN)
        fc.signature = catalogSigned(path, file, fc.signer) ? "Signed" : "Unsigned";
    else fc.signature = "Invalid";
    CloseHandle(file);
    return fc;
}
