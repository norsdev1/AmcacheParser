// Colours and small helpers, the same as in the other tools.
#pragma once
#include "win.hpp"
#include <windowsx.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <d2d1.h>
#include <dwrite.h>
#include <wincodec.h>
#include <ntsecapi.h>
#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cwchar>
#include <exception>
#include <mutex>
#include <thread>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

static const wchar_t* APP_NAME = L"AmcacheParser";
static const wchar_t* APP_VERSION = L"1.0.0";

// ============================================================ theme (Q blue)
typedef D2D1_COLOR_F Col;
static Col Rgb(float r, float g, float b, float a = 1) { return { r, g, b, a }; }
static Col Rgb8(int r, int g, int b) { return { r / 255.f, g / 255.f, b / 255.f, 1 }; }
static Col Alpha(Col c, float a) { c.a = a; return c; }
static const Col C_BG = Rgb(0.055f, 0.063f, 0.078f), C_PANEL = Rgb(0.078f, 0.090f, 0.114f), C_LINE = Rgb(0.137f, 0.157f, 0.200f),
                 C_TEXT = Rgb(0.90f, 0.91f, 0.94f), C_DIM = Rgb(0.56f, 0.59f, 0.66f), C_ACCENT = Rgb(0.29f, 0.51f, 1.0f),
                 C_RED = Rgb(0.94f, 0.32f, 0.37f), C_GREEN = Rgb(0.24f, 0.84f, 0.55f), C_AMBER = Rgb(0.96f, 0.65f, 0.14f),
                 C_HOVER = Rgb(0.11f, 0.125f, 0.16f), C_ROW_SEL = Rgb8(32, 58, 112);

// ============================================================ helpers
static std::wstring Lower(std::wstring s) { if (!s.empty()) CharLowerBuffW(&s[0], (DWORD)s.size()); return s; }
static std::wstring DirOf(const std::wstring& p) { size_t i = p.find_last_of(L"\\/"); return i == std::wstring::npos ? L"" : p.substr(0, i); }
static std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t b[2048]; va_list a; va_start(a, f);
#ifdef __MINGW32__
    __mingw_vsnwprintf(b, 2047, f, a);
#else
    _vsnwprintf(b, 2047, f, a);
#endif
    va_end(a); b[2047] = 0; return b;
}
static std::vector<std::wstring> SplitLines(const std::wstring& t) {
    std::vector<std::wstring> out; size_t s = 0;
    for (size_t i = 0; i <= t.size(); i++) {
        if (i == t.size() || t[i] == L'\n') {
            std::wstring l = t.substr(s, i - s);
            if (!l.empty() && l.back() == L'\r') l.pop_back();
            out.push_back(l); s = i + 1;
        }
    }
    while (!out.empty() && out.back().empty()) out.pop_back();
    return out;
}
static ULONGLONG FtToU(const FILETIME& f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static std::wstring FmtTime(ULONGLONG u) {
    if (!u) return L"-";
    FILETIME f; f.dwLowDateTime = (DWORD)u; f.dwHighDateTime = (DWORD)(u >> 32);
    SYSTEMTIME st, lt;
    if (!FileTimeToSystemTime(&f, &st)) return L"-";
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &st, &lt)) lt = st;
    return Fmt(L"%04u-%02u-%02u %02u:%02u:%02u", lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond);
}
