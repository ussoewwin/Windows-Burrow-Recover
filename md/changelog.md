# Changelog

## Version 1.0.0

- **Initial release**: Rust + `eframe`/`egui` (glow) Windows deleted-file recovery utility with custom title bar, pill navigation, footer status bar, Obsidian Charcoal + Emerald Teal theme, embedded mascot icon, `requireAdministrator` manifest and `build.bat` (`--remap-path-prefix`) packaging.
- **Multi-path raw readers**: unbuffered `FILE_FLAG_NO_BUFFERING` volume handle and `\\.\\PhysicalDriveN` (mapped via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`) are opened alongside the buffered volume handle; erased-looking regions are re-read through every path and the richest result is kept (also applied to carved-object recovery).
- **NTFS $MFT recovery**: boot sector parsing, fragmented `$MFT` runlist walk, update-sequence-array fixup, `$FILE_NAME` (Win32 / DOS namespace selection), resident and non-resident unnamed `$DATA`, `$ATTRIBUTE_LIST` extension-record runlist merging, full-path reconstruction, `$Bitmap` free / reused cluster state, and recovery with per-cluster classification (data / 0xFF / 0x00, data survival rate).
- **TRIM-aware raw reads**: clusters of deleted entries are read from the raw volume regardless of `$Bitmap` state; per-cluster data survival is measured and logged.
- **Live fragment salvage**: multi-pass keyword search (UTF-8 and UTF-16LE) over free clusters or the whole volume with immediate window capture around every hit (`salvage_p<pass>_<offset>.bin`).
- **Signature carving**: ZIP (PK local header + EOCD), PNG (IHDR + IEND), JPEG (FFD8FF + FFD9) and PDF (`%PDF-` + `%%EOF`) carving with selectable hits and recovery.
- **Volume Shadow Copy sources**: `vssadmin list shadows` parsing, shadow copy volumes offered in the target selector.
- **Six-language interface**: Japanese, English, Simplified Chinese, Traditional Chinese, French and Spanish tables with runtime switching from the Settings tab; `settings.txt` persistence next to the executable.
- **Tests**: unit tests for runlist / fixup / i18n table coverage and end-to-end tests over a synthetic NTFS image (scan, recover, carve, carve recover, salvage).
- **Real-volume probe (`--probe <volume> [out-file]`)**: elevated verification mode that prints the scan summary, the largest deleted entry, and recovers the largest deleted non-resident file (no size limit) to `%TEMP%\dr_probe_out` with its per-cluster data survival report.
- See [Release Notes v1.0.0](https://github.com/ussoewwin/Windows-Data-Recover/releases/tag/v1.0.0) for details.
