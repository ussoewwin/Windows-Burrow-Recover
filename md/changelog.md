# Changelog

## Version 1.0.0

- **Initial release**: Rust + `eframe`/`egui` (glow) Windows deleted-file recovery utility with custom title bar, pill navigation, footer status bar, Obsidian Charcoal + Emerald Teal theme, embedded mascot icon, `requireAdministrator` manifest and `build.bat` (`--remap-path-prefix`) packaging.
- **Multi-path raw readers**: unbuffered `FILE_FLAG_NO_BUFFERING` volume handle and `\\.\\PhysicalDriveN` (mapped via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`) are opened alongside the buffered volume handle; erased-looking regions are re-read through every path and the richest result is kept (also applied to carved-object recovery).
- **Non-NTFS filesystems**: filesystem auto-detection (NTFS, FAT12/16/32, exFAT, ReFS, Ext2/3/4, HFS/HFS+/HFSX, APFS, UFS) and deleted-file recovery for FAT12/16/32 (8.3 + LFN, deleted directories, subdirectory walk, FAT chain / contiguous fallback), exFAT (entry sets, stream first cluster + data length, contiguous fallback), Ext2/3/4 (deleted inodes by dtime, direct + indirect block runs with sparse handling, directory-entry names), and whole-volume Known File Types raw file search for HFS/HFS+/HFSX, APFS, UFS and ReFS.
- **NTFS $MFT recovery**: boot sector parsing, fragmented `$MFT` runlist walk, update-sequence-array fixup, `$FILE_NAME` (Win32 / DOS namespace selection), resident and non-resident unnamed `$DATA`, `$ATTRIBUTE_LIST` extension-record runlist merging, full-path reconstruction, `$Bitmap` free / reused cluster state, and recovery with per-cluster classification (data / 0xFF / 0x00, data survival rate).
- **TRIM-aware raw reads**: clusters of deleted entries are read from the raw volume regardless of `$Bitmap` state; per-cluster data survival is measured and logged.
- **Live fragment salvage**: multi-pass keyword search (UTF-8 and UTF-16LE) over free clusters or the whole volume with immediate window capture around every hit (`salvage_p<pass>_<offset>.bin`).
- **Signature carving / Known File Types**: ZIP (PK local header + EOCD), PNG (IHDR + IEND), JPEG (FFD8FF + FFD9), PDF (`%PDF-` + `%%EOF`), 7z (next-header offset + size), BMP (header file size), GIF (block parser to the 0x3B trailer), RIFF WAV/AVI/WEBP (size field), SQLite (page size x page count) and ISO BMFF MP4/MOV/HEIC (atom walk) carving with selectable hits and recovery.
- **Bad-sector tolerant recovery**: chunk reads retried 3 times, then retried through alternate raw paths, then filled with 0x00 and counted as unreadable chunks so the remaining data still recovers.
- **Folder structure preservation**: optional (default on) recovery that recreates the reconstructed directory tree below the output folder.
- **Wildcard file masks**: filter box accepts semicolon-separated `*` / `?` masks (e.g. `*.jpg;*.docx`).
- **Volume Shadow Copy sources**: `vssadmin list shadows` parsing, shadow copy volumes offered in the target selector.
- **Six-language interface**: Japanese, English, Simplified Chinese, Traditional Chinese, French and Spanish tables with runtime switching from the Settings tab; `settings.txt` persistence next to the executable.
- **Tests**: unit tests for runlist / fixup / i18n table coverage and end-to-end tests over a synthetic NTFS image (scan, recover, carve, carve recover, salvage).
- **Real-volume probe (`--probe <volume> [out-file]`)**: elevated verification mode that prints the scan summary, the largest deleted entry, and recovers the largest deleted non-resident file (no size limit) to `%TEMP%\dr_probe_out` with its per-cluster data survival report.
- See [Release Notes v1.0.0](https://github.com/ussoewwin/Windows-Burrow-Recover/releases/tag/v1.0.0) for details.
