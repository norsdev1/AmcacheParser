# AmcacheParser

**English** · [Türkçe](README.tr.md)

AmcacheParser shows the files Windows recorded in the Amcache (`C:\Windows\AppCompat\Programs\Amcache.hve`), with their status on disk and digital signature. It is made for manual PC checks in FiveM and other games.

made by Nors

## Use
Run `build\AmcacheParser.exe`. Windows asks for administrator rights, because the Amcache is a protected system file. It needs Windows 10 or 11, 64-bit, and nothing else.

## What it shows
- **Executed Time**: when Windows wrote the file to the Amcache, usually its first run or a scan. A scan writes many files in the same second and also renews the time of older records, so rows with the same second were not run at that moment. The Amcache does not store an exact run time.
- **Status**: On disk, Modified or Not on disk.
- **Signature**: Signed, Unsigned or Invalid. The signer's name is in the details.
- **Path**: where the file was. Drivers (`.sys`) are in the list too.
- **SHA1**: the hash Windows recorded, empty if it recorded none. For files over 30 MB it covers only the first 30 MB.
- **File details** (right-click a file, then **Show details**): every value Windows recorded for the selected file, such as size, publisher and version, and when the file on disk was last changed.

It also applies the Amcache transaction logs, recovers records deleted from the Amcache, and reads the older Windows 7/8 format and the `Inventory*.db` files of newer Windows 11 builds.

## Filters
Filters that are on combine: **On disk** + **Unsigned** shows files that are on disk and unsigned.

| Filter | Shows |
|---|---|
| Modified | The file on disk is not the one the Amcache recorded (its SHA1 changed). Normal updates also cause this |
| Unsigned | Files without a valid digital signature |
| On disk | Files still at their path |
| Not on disk | Files deleted, moved, renamed or on a drive that is not connected |
| Since logon | Files recorded since the user's last logon |
| Renamed | The name inside the file (OriginalFileName) is not its name now. Installers and some normal programs also match |
| Recovered | Records deleted from the Amcache that could be recovered. Windows also removes old records by itself |

**Not on disk** is about the file, **Recovered** is about its record: the file is gone, or the record was deleted from the Amcache. With both on you see files that lost both.

**Close drivers** takes the drivers out of the list, **Show drivers** brings them back.

The search box looks in all values of a file.

## Amcache Bypass
The **Amcache Bypass** button looks for signs that the Amcache was deleted, reset or kept from recording:

| Check | Looks at |
|---|---|
| Amcache deleted | Deletions or renames of `Amcache.hve` in the change journal. The details say how far back the journal goes |
| Amcache created again | The file is newer than the Windows installation |
| Record history | Very few records, or the oldest one is much newer than Windows |
| Recording stopped | No new record in the last 7 days |
| Log files missing | `Amcache.hve.LOG1` and `.LOG2` |
| Recording service | The Program Compatibility Assistant service (PcaSvc) |
| Scan task | The Microsoft Compatibility Appraiser task |
| Turned off by policy | AppCompat policies in the registry |

FAIL is a clear sign, WARN means "look closer". Tweak and debloat programs also turn some of these off. The button is hidden when a copied Amcache folder is open.

## Controls
- Click a column header to sort. Drag the line between two headers to resize a column. Drag the line above the details to resize them.
- Right-click a file to show or copy its details, name, path or SHA1, or to open its folder or properties. **View on VirusTotal** opens the VirusTotal page of its SHA1 in the browser; the file itself is not uploaded. It is off for files over 30 MB, because their recorded SHA1 is not the hash of the whole file. Double-click also opens the folder.
- Right-click a detail row to copy it.
- Keys: F5 refresh · Ctrl+F search · Ctrl+C copy the selected file · Up / Down / PgUp / PgDn / Home / End move · Esc close menu, clear search or close the details.
- `AmcacheParser.exe <folder>` reads a copied Amcache folder instead of this PC's.

If AmcacheParser ever stops unexpectedly, it writes `AmcacheParser-error.txt` next to the exe.

## Source
- `src/core`: registry hive, transaction log and SQLite readers, and the list of file records.
- `src/win`: reading the live Amcache, signatures, the bypass checks and the window.
- `tests/selftest.cpp`: checks for `src/core`.

## Build
It uses no third-party libraries, only Windows itself. With MinGW-w64, run `build.bat` (Windows) or `./build_mingw.sh` (Linux).
