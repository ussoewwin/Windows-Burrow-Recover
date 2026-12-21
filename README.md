<p align="center">
  <img src="logo.png" alt="BurrowRecover" width="220" height="220" />
</p>

<h1 align="center">BurrowRecover</h1>

<p align="center">
  <strong>An open-source Windows deleted-file recovery utility written in Rust — NTFS $MFT recovery, TRIM-aware raw reads, live fragment salvage, signature carving, and Volume Shadow Copy sources, with a six-language GUI.</strong>
</p>

---

## Features

- **Single native executable**: Built with Rust + `eframe` / `egui` (OpenGL glow). No .NET runtime, Python, or external DLLs. A `requireAdministrator` manifest requests elevation at launch so raw volume access works immediately (a fallback "restart as administrator" button is also present).
- **TRIM-aware raw volume reads**: Every cluster of a deleted file is read from the raw volume (`\\.\D:`) regardless of the `$Bitmap` state — free, partly reused, or TRIM-affected. Nothing is skipped because the volume reports the space as unused.
- **Multi-path raw readers**: Besides the buffered volume handle, `BurrowRecover` opens an unbuffered `FILE_FLAG_NO_BUFFERING` handle and a `\\.\\PhysicalDriveN` handle mapped through `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`. Any region that comes back fully erased (0x00 / 0xFF) is re-read through every alternate path and the path returning the most data clusters is kept; the log reports when an alternate path improved a read.
- **Non-NTFS filesystems** (`src/fsdetect.rs`, `src/fsother.rs`): automatic detection from the boot sector / superblock and deleted-file recovery for **FAT12/16/32** (8.3 + LFN directory entries, deleted entries and deleted directories, subdirectory walk, FAT chain with contiguous fallback), **exFAT** (directory entry sets including deleted InUse-bit sets, stream first cluster + data length, FAT chain with contiguous fallback), **Ext2/3/4** (deleted inode scan by dtime, direct + single/double/triple indirect block mapping with sparse runs, directory-entry name/path lookup), and **HFS / HFS+ / HFSX, APFS, UFS, ReFS** via whole-volume Known File Types raw file search (raw hits are listed as deleted entries and recovered through the same engine). Carving and fragment salvage also work on any detected filesystem (whole volume when no $Bitmap is available).
- **Mandatory full-volume scan (no options)**: every scan always performs two passes — the filesystem metadata pass (NTFS $MFT, FAT/exFAT directory entries, Ext inodes; raw search for HFS/APFS/UFS/ReFS) and then a full cluster-by-cluster pass over the entire volume for Known File Types signatures. The volume pass runs in parallel 8 MiB chunks across up to 24 worker threads (thread-safe positional reads, 64-byte lookahead, chunk-local validation first, header-size validation in memory for BMP/RIFF/SQLite/7z). `$Bitmap` is always read for NTFS. Every validated hit in a **free** cluster (deleted candidate) is added to the result list and can be recovered through the same engine; signature matches in **used** clusters belong to existing files, so they are counted and reported in the log but neither validated nor listed. Terminator searches (ZIP EOCD, PNG IEND, JPEG EOI, PDF `%%EOF`) are indexed once per chunk and cached per worker thread, so a region beyond a chunk is read from the volume at most once however many candidate signatures fall into it. Hits beyond the 2,000,000 entry cap are still counted and the truncation is reported with both numbers. The scan has no options: the volume pass cannot be skipped or restricted.
- **NTFS $MFT recovery** (`src/ntfs.rs`, `src/scan.rs`, `src/recover.rs`):
  - Reads the boot sector and walks the fragmented `$MFT` runlist itself (64-bit offsets, sector-aligned raw reads).
  - Parses `FILE` records with the update-sequence-array fixup, `$FILE_NAME` (Win32 / DOS namespace selection), unnamed `$DATA` (resident and non-resident), and `$ATTRIBUTE_LIST` extension records (runlists split across extension records are merged by start VCN).
  - Lists deleted files and directories with reconstructed full paths, sizes, timestamps, record numbers, data-run counts, and `$Bitmap` cluster state (`Free (deleted)` / `Partly reused`).
  - Resident data stored inside the MFT record is recovered directly from the record.
  - Non-resident files are recovered by streaming their data runs; every cluster read is classified as **data**, **0xFF** or **0x00** and the data survival rate is reported in the log.
- **Live fragment salvage** (`src/salvage.rs`): searches free clusters (or the whole volume) for a keyword — UTF-8 and UTF-16LE — across several passes and immediately writes the window around every hit (`before` / `after`, configurable in KB) to disk before continuing the scan. Repeated passes capture fragments while TRIM erasure is still in progress.
- **Signature carving / Known File Types** (`src/carve.rs`): format-aware carving of free clusters (or the whole volume) with reliable end / size detection for **ZIP** (local header + EOCD, covers DOCX/XLSX/PPTX/JAR), **PNG** (IHDR + IEND), **JPEG** (FFD8FF + FFD9), **PDF** (`%PDF-` + `%%EOF`), **7z** (next-header offset + size), **BMP** (header file size), **GIF** (block parser to the 0x3B trailer), **RIFF** (WAV / AVI / WEBP size field), **SQLite** (page size × page count) and **ISO BMFF** (MP4 / MOV / HEIC atom walk). Selectable hits are written to the output folder.
- **Bad-sector tolerant recovery**: each data chunk is retried three times; if it still cannot be read it is re-read through the alternate raw paths, and as a last resort filled with 0x00 while the rest of the file continues. Unreadable chunks are counted and reported separately in the log.
- **Folder structure preservation**: recovered files are written below the output folder mirroring the reconstructed original directory tree (toggle in Settings; off = flat output).
- **Wildcard file masks**: the filter box accepts semicolon-separated masks (`*.jpg;*.docx`, `?` and `*` supported) in addition to substring search on name / path.
- **Volume Shadow Copy sources** (`src/winutil.rs`): enumerates snapshots with `vssadmin list shadows` and offers each shadow copy volume (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`) in the target combo box, so pre-deletion copies can be scanned with the same engine.
- **Six-language interface**: Japanese (`日本語`), English, Simplified Chinese (`简体中文`), Traditional Chinese (`繁體中文`), French (`Français`) and Spanish (`Español`), switchable at runtime from the Settings tab.
- **House UI**: custom title bar, pill navigation, footer status bar, Obsidian Charcoal + Emerald Teal palette, embedded mascot icon, per-row details panel, filter / sort, virtualized result tables and a live log.
- **Persistent configuration**: language, output folder, default toggles and salvage options are stored in `settings.txt` next to the executable.

---

## Screenshots

### MFT Recovery tab

Custom title bar with mascot icon, pill navigation, target volume selector, scan controls, virtualized deleted-entry table, output folder row and live log.

<img src="png/01_mft.png" width="620" alt="MFT Recovery tab" />

---

## Usage

1. Start `BurrowRecover.exe` and accept the elevation prompt.
2. **MFT Recovery** tab: choose the target volume (`D:` etc.) or a shadow copy, then click **Start scan**.
3. Filter / sort the deleted entries (wildcard masks such as `*.jpg;*.docx` work), tick the files to recover, select an output folder on **another** volume (a warning is shown if it is the same volume) and click **Recover selected**.
4. Read the log: each recovered file reports its data survival rate and the number of data / 0xFF / 0x00 clusters read.
5. **Carving / Fragment Salvage** tab:
   - *Carving*: select the maximum carved object size and click **Start carving** for ZIP / PNG / JPEG / PDF hits, then recover the selected hits.
   - *Fragment salvage*: enter a keyword (part of the deleted file name, a ZIP entry name, etc.), the number of passes and the before / after window in KB, then click **Start fragment salvage**. Each hit is saved immediately (`salvage_p<pass>_<offset>.bin`).

---

## `settings.txt`

```text
Language=Japanese          # Japanese / English / ChineseSimp / ChineseTrad / French / Spanish
OutDir=D:\recovered        # output folder for recovered files and fragments
CarveFreeOnly=true         # restrict carving and salvage to free clusters
CarveMaxMB=512             # maximum carved object size
SalvageNeedle=flash_attn   # last salvage keyword
SalvagePasses=3            # number of salvage passes
PreserveTree=true          # recreate the original folder tree below OutDir
SalvageBeforeKB=512        # bytes captured before a hit
SalvageAfterKB=4096        # bytes captured after a hit
SalvageUtf16=true          # also search the UTF-16LE encoding of the keyword
```

---

## Requirements

- Windows 10 / 11 (x64)
- Administrator rights (raw volume access)
- Rust toolchain (stable) to build from source

---

## Build

```bat
build.bat
```

`build.bat` sets `RUSTFLAGS=--remap-path-prefix=...` so no local path or user name is embedded in the published binary, runs `cargo build --release`, and copies `target\release\BurrowRecover.exe` to the repository root as `BurrowRecover.exe`.

```sh
cargo test
```

Runs unit tests (`ntfs.rs`, `i18n.rs`) and the end-to-end test (`tests/engine.rs`) over a synthetic NTFS image: scan, recover (non-resident, resident, erased, reused, `$ATTRIBUTE_LIST` split), carve, carve recover and fragment salvage (UTF-8 / UTF-16LE, repeated passes).

Verification modes (all require elevation):

| Mode | Arguments | Purpose |
| --- | --- | --- |
| `--probe` | `<volume> [out-file]` | Full scan (metadata + whole volume) plus recovery of the largest deleted file with its survival report |
| `--full-scan` | `<volume> [out-file]` | Full scan only; prints records, entries, raw hits (found / listed / in-use / truncated) and a progress line every 30 s |
| `--deep-sample` | `<volume> <MiB> [out-file] [max-MiB]` | Benchmarks the whole-volume pass on the first `<MiB>` megabytes |
| `--io-sample` | `<volume> <MiB> [out-file]` | Benchmarks raw sequential read throughput |

Because the full-volume pass is mandatory, `--probe` on a 2 TB volume takes as long as a GUI scan.

---

## Changelog

See [md/changelog.md](md/changelog.md).

---

## License

MIT License. See [LICENSE](LICENSE).
