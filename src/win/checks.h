// "Amcache Bypass" checks: signs that the Amcache was deleted, reset or kept from recording.
#pragma once
#include "common.h"
#include <winioctl.h>
#include <taskschd.h>
#include <oleauto.h>
#include <set>

struct Check { int status = 0; std::wstring name, result, detail; };   // status: 0 OK, 1 FAIL, 2 WARN
struct RecordFacts { int files = 0; ULONGLONG oldest = 0, newest = 0; };   // from the loaded list
static const ULONGLONG DAY = 864000000000ULL;                          // in FILETIME units

static bool RegDword(const wchar_t* key, const wchar_t* val, DWORD& out) {
    DWORD sz = sizeof(out);
    return RegGetValueW(HKEY_LOCAL_MACHINE, key, val, RRF_RT_REG_DWORD, nullptr, &out, &sz) == ERROR_SUCCESS;
}
static ULONGLONG WindowsInstallTime() {   // a big Windows update counts as an install too
    DWORD t = 0;
    return RegDword(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"InstallDate", t) && t ? (t + 11644473600ULL) * 10000000ULL : 0;
}
static ULONGLONG Now() { FILETIME f; GetSystemTimeAsFileTime(&f); return FtToU(f); }

static Check DeletedCheck(const std::wstring& dir) {
    Check c; c.name = L"Amcache deleted"; c.status = 2; c.result = L"Could not check";
    BY_HANDLE_FILE_INFORMATION fi{};
    HANDLE hd = CreateFileW(dir.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    bool ok = hd != INVALID_HANDLE_VALUE && GetFileInformationByHandle(hd, &fi);
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
    if (!ok) { c.detail = L"The Amcache folder could not be opened:\n    " + dir; return c; }
    ULONGLONG folder = (ULONGLONG)fi.nFileIndexHigh << 32 | fi.nFileIndexLow;

    std::wstring vol = L"\\\\.\\" + dir.substr(0, 2);
    HANDLE hv = CreateFileW(vol.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    USN_JOURNAL_DATA jd{}; DWORD br = 0;
    if (hv == INVALID_HANDLE_VALUE || !DeviceIoControl(hv, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &br, nullptr)) {
        DWORD e = GetLastError();
        if (hv != INVALID_HANDLE_VALUE) CloseHandle(hv);
        if (e == ERROR_JOURNAL_NOT_ACTIVE) c.result = L"Journal is off";
        c.detail = e == ERROR_JOURNAL_NOT_ACTIVE ? L"The change journal of the Windows drive is turned off, so deletions cannot be seen." : Fmt(L"The change journal could not be read (error %lu).", e);
        return c;
    }
    READ_USN_JOURNAL_DATA rd{}; rd.StartUsn = jd.FirstUsn; rd.ReasonMask = 0xFFFFFFFF; rd.UsnJournalID = jd.UsnJournalID;
    std::vector<BYTE> buf(1 << 20);
    std::set<std::pair<ULONGLONG, bool>> seen;   // (file id, renamed): a delete is written more than once
    ULONGLONG first = 0;
    int found = 0;
    std::wstring list;
    while (DeviceIoControl(hv, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &br, nullptr) && br > sizeof(USN)) {
        USN next = *(USN*)buf.data();
        for (DWORD off = sizeof(USN); off + sizeof(USN_RECORD) <= br;) {
            auto* r = (USN_RECORD*)(buf.data() + off);
            if (r->RecordLength == 0 || off + r->RecordLength > br) break;
            if (r->MajorVersion == 2) {
                if (!first) first = (ULONGLONG)r->TimeStamp.QuadPart;
                bool gone = r->Reason & USN_REASON_FILE_DELETE, moved = r->Reason & USN_REASON_RENAME_OLD_NAME;
                if ((gone || moved) && r->ParentFileReferenceNumber == folder &&
                    Lower(std::wstring((const wchar_t*)((const BYTE*)r + r->FileNameOffset), r->FileNameLength / 2)) == L"amcache.hve" &&
                    seen.insert({ r->FileReferenceNumber, moved }).second) {
                    list += FmtTime((ULONGLONG)r->TimeStamp.QuadPart) + (moved ? L"  Amcache.hve was renamed or moved away\n" : L"  Amcache.hve was deleted\n");
                    found++;
                }
            }
            off += r->RecordLength;
        }
        if (next == rd.StartUsn) break;
        rd.StartUsn = next;
    }
    CloseHandle(hv);
    c.status = found ? 1 : 0;
    c.result = found ? Fmt(L"%d found", found) : L"Not deleted";
    c.detail = found ? list : L"The change journal has no deletion of Amcache.hve.\n";
    if (first) c.detail += L"\nThe journal goes back to " + FmtTime(first) + L". Older deletions are not visible.";
    return c;
}

static Check CreatedCheck(const std::wstring& dir, ULONGLONG installed) {
    Check c; c.name = L"Amcache created again";
    WIN32_FILE_ATTRIBUTE_DATA ad{};
    if (!GetFileAttributesExW((dir + L"\\Amcache.hve").c_str(), GetFileExInfoStandard, &ad)) {
        DWORD e = GetLastError();
        bool gone = e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
        c.status = gone ? 1 : 2; c.result = gone ? L"Amcache.hve is missing" : L"Could not check";
        c.detail = L"    " + dir + L"\\Amcache.hve" + Fmt(L"\nError %lu", e);
        return c;
    }
    ULONGLONG made = FtToU(ad.ftCreationTime);
    c.detail = L"Amcache.hve created: " + FmtTime(made) + L"\nWindows installed: " + (installed ? FmtTime(installed) : L"unknown");
    bool late = installed && made > installed + 3 * DAY;
    c.status = late ? 2 : 0;
    c.result = late ? L"Newer than Windows" : L"No";
    if (late) c.detail += L"\n\nWindows makes this file when it is installed. A newer file means the old one was deleted,\nor Windows replaced a damaged one.";
    return c;
}

static Check HistoryCheck(const RecordFacts& f, ULONGLONG installed) {
    Check c; c.name = L"Record history";
    c.detail = Fmt(L"File records: %d\n", f.files) + L"Oldest record: " + FmtTime(f.oldest) + L"\nWindows installed: " + (installed ? FmtTime(installed) : L"unknown");
    if (!f.files) { c.status = 1; c.result = L"No records"; return c; }
    bool old = !installed || Now() > installed + 7 * DAY;      // a fresh Windows has few records anyway
    bool few = old && f.files < 100, late = installed && f.oldest > installed + 7 * DAY;
    c.status = few || late ? 2 : 0;
    c.result = few ? Fmt(L"Only %d records", f.files) : late ? L"Starts late" : L"Normal";
    if (few || late) c.detail += L"\n\nA Windows that has been in use for a while normally has hundreds of records,\nthe oldest from around the day it was installed. Older records may have been removed.";
    return c;
}

static Check NewestCheck(const RecordFacts& f) {
    Check c; c.name = L"Recording stopped";
    ULONGLONG now = Now();
    bool stale = !f.newest || now > f.newest + 7 * DAY;
    c.status = stale ? 2 : 0;
    c.result = stale ? L"No new records" : L"No";
    c.detail = L"Newest record: " + FmtTime(f.newest);
    if (stale) c.detail += L"\n\nNothing was recorded in the last 7 days. The PC was not used, or recording is turned off.";
    return c;
}

static Check LogsCheck(const std::wstring& dir) {
    Check c; c.name = L"Log files missing";
    for (const wchar_t* n : { L"Amcache.hve.LOG1", L"Amcache.hve.LOG2" })
        if (GetFileAttributesW((dir + L"\\" + n).c_str()) == INVALID_FILE_ATTRIBUTES) c.detail += std::wstring(n) + L" is missing\n";
    c.status = c.detail.empty() ? 0 : 2;
    c.result = c.detail.empty() ? L"No" : L"Missing";
    c.detail += c.detail.empty() ? L"Amcache.hve.LOG1 and .LOG2 are next to the Amcache." : L"\nWindows keeps the newest changes in these files.";
    return c;
}

static const wchar_t* TWEAK_NOTE = L"\n\nTweak and debloat programs also do this, so it is not proof by itself.";

static Check ServiceCheck() {
    Check c; c.name = L"Recording service (PcaSvc)"; c.status = 2; c.result = L"Could not check";
    DWORD start = 0, state = 0;
    if (!RegDword(L"SYSTEM\\CurrentControlSet\\Services\\PcaSvc", L"Start", start)) {
        c.status = 1; c.result = L"Service is missing";
        c.detail = std::wstring(L"The Program Compatibility Assistant service does not exist on this PC.") + TWEAK_NOTE;
        return c;
    }
    if (SC_HANDLE m = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE s = OpenServiceW(m, L"PcaSvc", SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS st{};
            if (QueryServiceStatus(s, &st)) state = st.dwCurrentState;
            CloseServiceHandle(s);
        }
        CloseServiceHandle(m);
    }
    bool off = start == SERVICE_DISABLED, running = state == SERVICE_RUNNING;
    c.detail = std::wstring(L"Program Compatibility Assistant service: ") + (off ? L"disabled" : L"enabled") + (running ? L", running" : state ? L", not running" : L"");
    if (off || state) { c.status = off ? 1 : running ? 0 : 2; c.result = off ? L"Disabled" : running ? L"Running" : L"Not running"; }
    if (off) c.detail += TWEAK_NOTE;
    return c;
}

static Check TaskCheck() {
    Check c; c.name = L"Scan task (Compatibility Appraiser)"; c.status = 2; c.result = L"Could not check";
    static const GUID clsid = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };   // TaskScheduler
    ITaskService* svc = nullptr; ITaskFolder* dir = nullptr; IRegisteredTaskCollection* tasks = nullptr;
    VARIANT none; VariantInit(&none);
    BSTR path = SysAllocString(L"\\Microsoft\\Windows\\Application Experience");
    HRESULT hr = CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER, __uuidof(ITaskService), (void**)&svc);
    if (SUCCEEDED(hr)) hr = svc->Connect(none, none, none, none);
    bool connected = SUCCEEDED(hr);
    if (connected) hr = svc->GetFolder(path, &dir);
    if (SUCCEEDED(hr)) hr = dir->GetTasks(TASK_ENUM_HIDDEN, &tasks);
    LONG n = 0;
    if (SUCCEEDED(hr)) hr = tasks->get_Count(&n);
    int found = 0, on = 0;
    for (LONG i = 1; SUCCEEDED(hr) && i <= n; i++) {
        VARIANT idx; idx.vt = VT_I4; idx.lVal = i;
        IRegisteredTask* t = nullptr;
        if (FAILED(tasks->get_Item(idx, &t))) continue;
        BSTR name = nullptr; VARIANT_BOOL en = VARIANT_FALSE;
        if (SUCCEEDED(t->get_Name(&name)) && name && std::wstring(name).rfind(L"Microsoft Compatibility Appraiser", 0) == 0 && SUCCEEDED(t->get_Enabled(&en))) {
            found++; on += en != VARIANT_FALSE;
            c.detail += std::wstring(name) + (en ? L": enabled\n" : L": disabled\n");
        }
        SysFreeString(name);
        t->Release();
    }
    if (tasks) tasks->Release();
    if (dir) dir->Release();
    if (svc) svc->Release();
    SysFreeString(path);
    if (!connected) { c.detail = Fmt(L"The Task Scheduler could not be opened (error 0x%08lX).", (unsigned long)hr); return c; }
    if (FAILED(hr) && hr != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && hr != HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)) { c.detail = Fmt(L"The task folder could not be read (error 0x%08lX).", (unsigned long)hr); return c; }
    c.status = on ? 0 : 2;
    c.result = on ? L"Enabled" : found ? L"Disabled" : L"Task is missing";
    if (!found) c.detail = L"There is no Microsoft Compatibility Appraiser task on this PC.";
    if (!on) c.detail += std::wstring(L"\n\nThis task scans the PC and adds programs to the Amcache.") + TWEAK_NOTE;
    return c;
}

static Check PolicyCheck() {
    Check c; c.name = L"Turned off by policy";
    const wchar_t* key = L"SOFTWARE\\Policies\\Microsoft\\Windows\\AppCompat";
    DWORD v;
    for (const wchar_t* n : { L"DisableInventory", L"DisablePCA", L"DisableEngine" })
        if (RegDword(key, n, v) && v) c.detail += Fmt(L"%ls = %lu\n", n, v);
    if (RegDword(key, L"AITEnable", v) && !v) c.detail += L"AITEnable = 0\n";
    c.status = c.detail.empty() ? 0 : 2;
    c.result = c.detail.empty() ? L"No" : L"Yes";
    if (c.detail.empty()) c.detail = L"No policy turns off program recording.";
    else c.detail = std::wstring(L"HKLM\\") + key + L"\n" + c.detail + TWEAK_NOTE;
    return c;
}

static std::vector<Check> RunChecks(const std::wstring& dir, const RecordFacts& f) {
    ULONGLONG installed = WindowsInstallTime();
    return { DeletedCheck(dir), CreatedCheck(dir, installed), HistoryCheck(f, installed), NewestCheck(f), LogsCheck(dir),
             ServiceCheck(), TaskCheck(), PolicyCheck() };
}
