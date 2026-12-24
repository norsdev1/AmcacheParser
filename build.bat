@echo off
rem Build AmcacheParser with MinGW-w64 (g++ and windres on PATH)
if not exist build mkdir build
windres -I res res\app.rc -O coff -o build\app.res.o || exit /b 1
g++ -std=c++17 -O2 -DNDEBUG -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -municode -mwindows -static -s -o build\AmcacheParser.exe src\core\amcache.cpp src\core\hive.cpp src\core\sqlite_read.cpp src\win\main.cpp src\win\acquire.cpp src\win\verify.cpp build\app.res.o -lwintrust -lcrypt32 -lshell32 -lgdi32 -luser32 -ladvapi32 -ldwmapi -ld2d1 -ldwrite -lwindowscodecs -lsecur32 -lole32 -loleaut32 -luuid || exit /b 1
del build\app.res.o
echo Built build\AmcacheParser.exe
