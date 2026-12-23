# BurrowRecover Complete User Guide

**BurrowRecover** is a single-executable Windows data recovery utility written in Rust (`eframe` / `egui` + OpenGL glow). It combines NTFS `$MFT` recovery, TRIM-aware raw reads, live fragment salvage, Known File Types carving, virtual disk / software RAID / BitLocker decryption backends, a paged Hex Viewer with templates and search, scan persistence (`.scn`), and resumable multi-pass imaging (`.smap`).

This guide is written so that every procedure can be reproduced step by step: each section names the exact control to click, what appears, what is written to disk, and how to confirm the result in the log.

---

## Table of Contents

1. [Overview, Requirements & Golden Rules](#1-overview-requirements--golden-rules)
2. [Launch & Interface Layout](#2-launch--interface-layout)
3. [Supported Target Sources & Path / URI Syntax](#3-supported-target-sources--path--uri-syntax)
4. [Supported Filesystems](#4-supported-filesystems)
5. [Tab-by-Tab Reference](#5-tab-by-tab-reference)
   - [5.1 File Recovery Tab](#51-file-recovery-tab)
   - [5.2 Carving / Fragment Salvage Tab](#52-carving--fragment-salvage-tab)
   - [5.3 Disk Tools Tab](#53-disk-tools-tab)
   - [5.4 Settings Tab](#54-settings-tab)
6. [Paged Hex Viewer & Preview Window](#6-paged-hex-viewer--preview-window)
7. [Custom File Types Reference](#7-custom-file-types-reference)
   - [7.1 `filetypes.txt` Format](#71-filetypestxt-format)
   - [7.2 `filetypes.xml` (R-Studio Compatible) Format](#72-filetypesxml-r-studio-compatible-format)
8. [`settings.txt` Full Reference](#8-settingstxt-full-reference)
9. [Command-Line Verification & Benchmark Modes](#9-command-line-verification--benchmark-modes)
10. [Recovery Playbooks by Scenario](#10-recovery-playbooks-by-scenario)
11. [Troubleshooting & FAQ](#11-troubleshooting--faq)

---

## 1. Overview, Requirements & Golden Rules

### Requirements

- **OS**: Windows 10 / 11 (x64)
- **Privileges**: Administrator rights (required for raw volume `\\.\D:`, physical disk `\\.\PhysicalDriveN`, and VSS snapshot access)
- **Runtime**: None (standalone native `BurrowRecover.exe`; no .NET, Python, or external DLLs)
- **Free space**: recovered files are written in full, so the output volume needs at least the total size of everything you recover

### Administrator Elevation

`BurrowRecover.exe` embeds a `requireAdministrator` manifest so Windows prompts for elevation on launch. If started without elevation, an amber warning banner and a **Restart as administrator** button appear at the top (also available in **Settings** and reflected in the footer). Raw volume reads fail without it.

### Golden Rules of Data Recovery

1. **Never recover or write images onto the same volume you are scanning.**
   Writing recovered files back to the source volume (for example scanning `D:` and saving to `D:\recovered`) can overwrite unrecovered deleted clusters. BurrowRecover shows an amber warning when the source and output drive letters match — always choose a **different physical disk or external drive**.
2. **Stop writing to the affected drive immediately.**
   Avoid downloads, installs, or temp-file creation. For SSDs facing TRIM, use **Fragment salvage** or create an image right away.
3. **Image unstable or failing drives first.**
   Repeated direct scans can worsen hardware degradation. Use **Disk Tools → Create image** (with `.smap` resume) to capture readable sectors first, then scan and recover from the resulting `.img` file.

---

## 2. Launch & Interface Layout

The application uses a custom frameless window styled in Obsidian Charcoal + Emerald Teal.

| Region | Description |
| --- | --- |
| **Custom title bar** | Mascot icon, app title, version, drag-to-move, double-click to maximize, minimize, maximize, close (auto-saves `settings.txt` on close). |
| **Navigation bar (4 tabs)** | **File Recovery** / **Carving / Fragment Salvage** / **Disk Tools** / **Settings**. |
| **Main workspace** | Tab controls and virtualized high-capacity result tables. |
| **Log panel** | Timestamped live log (keeps the latest 500 lines: startup, scan stats, alternate raw reads, data survival ratios, errors) with **Clear** button. |
| **Footer status bar** | Current operation status on the left; administrator state (`yes` / `no`) on the right. |

**Six-language runtime switching**: Switch between `日本語`, `English`, `简体中文`, `繁體中文`, `Français`, and `Español` in **Settings**. All UI labels, tree items, engine error messages, and logs update immediately, and the choice is saved to `settings.txt`.

<img src="../png/18_ja_ui.png" width="500" alt="Japanese UI" />

All screenshots in this guide were rendered at native 2× resolution (2480 × 1640). List contents show **example data from a demo scan** so that every panel appears in its populated state; on a real volume the same panels are filled with your scan results.

<img src="../png/01_mft.png" width="500" alt="File Recovery tab" />

---

## 3. Supported Target Sources & Path / URI Syntax

Select a source from the **Target** dropdown on the **File Recovery** tab or type directly into the **Path** box. Click **Refresh** to re-enumerate drives, physical disks, and shadow copies (the log then shows how many drives and shadow copies were found).

| Source Type | Syntax / Example | Description |
| --- | --- | --- |
| **Logical volume** | `D:` / `\\.\D:` | NTFS, FAT, exFAT, Ext, etc. USB/removable media are tagged `[USB]`. |
| **Physical disk** | `\\.\PhysicalDrive0` | Enumerated as `[Disk] PhysicalDriveN` when elevated. Used for partition scans, imaging, and raw Hex inspection. |
| **VSS shadow copy** | `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN` | Enumerated via `vssadmin list shadows` when elevated. Selecting a VSS target automatically turns **Include existing files** on. |
| **Raw disk image** | `E:\backup\volume.img` (`.dd` / `.bin`) | Output from Disk Tools imaging or third-party raw images. |
| **Virtual disk** | `E:\vm\disk.vhd` / `disk.vhdx` / `disk.vmdk` | Read-only direct backends for VHD (Fixed & Dynamic `conectix`+`cxsparse`), VHDX (`vhdxfile` Header/Region/Metadata/BAT), and VMDK (`KDMV` monolithicSparse & ASCII descriptor `FLAT` extent). |
| **Range view** | `path@offset+size` / `path@offset` | Offsets and sizes accept decimal or `0x` hex.<br>Example: `D:@0x100000+0x190000000` |
| **Software RAID** | `raid://<level>?stripe=<bytes>&m=<p1>&m=<p2>...` | `<level>`: `jbod`, `raid0`, `raid1`, `raid5ls`, `raid5la`, `raid5rs`, `raid5ra`, `raid10`. Use `m=MISSING` for a failed/absent disk. Spaces and special characters are percent-encoded. |
| **BitLocker** | `bitlocker://<path>?key=<48-digits>` | Transparently decrypts using a 48-digit recovery password (8 groups of 6 digits). `<path>` can be a volume, image, range, or RAID URI. |

> **Tip**: Use the **Disk Tools** builders for partition ranges, RAID arrays, and BitLocker unlocking to generate properly formatted URIs automatically.

---

## 4. Supported Filesystems

`fsdetect::open_any` auto-detects the filesystem from the boot sector / superblock (reading up to 70,000 bytes to cover UFS2 at offset 65536).

| Filesystem | Engine | Capabilities |
| --- | --- | --- |
| **NTFS** | Metadata (`$MFT`) | Fragmented `$MFT` runlist walk, USA fixup, `$FILE_NAME` (Win32/DOS), resident & non-resident `$DATA`, `$ATTRIBUTE_LIST` extension record merging by VCN, `$Bitmap` free-cluster check, **LZNT1 decompression**, **ADS (Alternate Data Streams)**, **`$REPARSE_POINT` symlink/junction target decoding**, timestamps & attributes. |
| **FAT12 / FAT16 / FAT32** | Metadata | 8.3 + LFN (UTF-16), deleted entries & directories (`0xE5`), recursive subdirectory walk, FAT chain with contiguous fallback. |
| **exFAT** | Metadata | Directory entry sets (including cleared `InUse` deleted sets), stream start cluster + data length, FAT chain + **`NoFatChain` (`0x02`) contiguous support**. |
| **Ext2 / Ext3 / Ext4** | Metadata | Deleted inodes by `dtime`, direct / single / double / triple indirect blocks + sparse runs, **Ext4 Extents trees (`0xF30A`)**, directory lookup + **slack-space deleted dirent names**. |
| **XFS (v4 / v5)** | Metadata | `XFSB` superblock, AG inode tables, v2/v3 `IN` inodes, `bmbt_rec_t` extents, short-form & data directories. **Auto-supports both v4 (no `ftype`) and v5 (`ftype`)** via `sb_versionnum` / `sb_features2`. |
| **HFS+ / HFSX** | Metadata | Volume Header (offset 1024) + **Catalog B-Tree leaf nodes**, data fork extents (classic HFS `BD` falls back to raw search). |
| **UFS1 / UFS2** | Metadata | Superblock (8192 / 65536), cylinder-group inode tables, direct & single indirect blocks, directory walk (falls back to raw search if unreadable). |
| **ReFS / APFS** | Raw search | Recognized and searched via full-volume Known File Types pass; hits are listed and recovered through the same engine. |
| **BitLocker** | Detect + Decrypt | Detects `-FVE-FS-`. Direct scans without a key report locked status. Once unlocked via `bitlocker://`, the inner filesystem (typically NTFS) is auto-detected. |

---

## 5. Tab-by-Tab Reference

### 5.1 File Recovery Tab

#### 1. Running a Scan (Mandatory Two-Pass Design)

1. Pick the source in **Target** (or type it in **Path**).
2. Optionally tick **Include existing files (for VSS / damaged FS)** and/or **Include ADS (NTFS)**.
3. Click **Start scan**. The button is disabled while a scan runs; **Stop** stays enabled.

Every scan always executes two passes:

1. **Filesystem metadata pass**: parses NTFS `$MFT`, FAT/exFAT directories, Ext inodes, XFS/HFS+/UFS metadata, etc.
2. **Full-volume parallel Known File Types pass**: scans the entire volume in 8 MiB chunks across up to 24 worker threads.
   - Validated hits in **free clusters** (deleted candidates) are listed and recoverable.
   - Signature matches in **used clusters** (existing files) are counted and logged only (not validated or listed).
   - Terminator searches (ZIP EOCD, PNG IEND, JPEG EOI, PDF `%%EOF`) are indexed once per chunk and cached per worker thread.
   - Maximum stored hits: **2,000,000**. Exceeding the cap truncates listing while the log reports both total found and listed counts.

When the scan finishes the log shows the scan summary (records scanned, deleted entries found, resident count), the whole-volume pass statistics, and the number of listed entries. Results appear in the table and the tree pane appears on the left.

**Scan checkboxes**:
- **Include existing files (for VSS / damaged FS)**: also lists non-deleted live files. Enable for VSS snapshots or partially corrupted directory trees.
- **Include ADS (NTFS)**: collects named NTFS `$DATA` streams (e.g. `file.txt:Zone.Identifier`) as individual entries.

#### 2. Filtering & Wildcard Masks

The **Filter** box matches both file name and full path (case-insensitive); the entry count (`Showing N / M`) updates as you type:

- **Substring**: e.g. `invoice`, `2026`
- **Wildcard masks**: `*` (zero or more chars), `?` (single char), separated by semicolons `;`:
  - `*.jpg;*.png;*.cr2`
  - `*.docx;*.xlsx;*.pdf`
  - `DSC_????.jpg`

The category pills in the tree pane (**All** / **Deleted** / **Existing**) narrow the list to that class; the counter in the toolbar (`Showing N / M`) always reflects the combined result.

<img src="../png/06_filter_deleted.png" width="500" alt="Deleted filter active" />

<img src="../png/07_filter_existing.png" width="500" alt="Existing filter with no matches" />

#### 3. Hierarchy Tree Pane & Bulk Check/Uncheck

Displayed to the left of the table after a scan:

- **Category nodes**: **All**, **Deleted**, **Existing** (each with entry counts).
- **Folders**: reconstructed folder tree (up to 400 folders). Clicking a folder filters to that folder **and its subfolders**. Small `✓` / `✗` buttons check or uncheck all files inside that subtree.
- **Extra Found Files**: grouped by extension (up to 200 extensions), each with `✓` / `✗` bulk check/uncheck buttons.

Tree filtering and the top text filter combine with logical AND.

<img src="../png/13_tree_extra.png" width="500" alt="Extra Found Files expanded" />

<img src="../png/14_folder_filter.png" width="500" alt="Folder filter active" />

#### 4. Table Columns & Cluster States

Click any header to toggle ascending/descending sort (Name, Path, Size, Modified, Record #).

<img src="../png/08_sort_name.png" width="500" alt="Sorted by name ascending" />

| Cluster State | Meaning |
| --- | --- |
| **Folder** | Directory entry (excluded from recovery file count). |
| **Resident (MFT)** | File content lives directly inside the `$MFT` record (100% survival rate when intact). |
| **Free (deleted)** | All clusters are marked unallocated in `$Bitmap` (may still be zeroed by TRIM on SSDs). |
| **Partly reused** | At least one cluster has been reallocated to another file. |
| **Free (deleted candidate)** | Validated raw Known File Types hit located in free space. |
| **In use (existing)** | Raw hit located in allocated space. |
| **Existing** | Live file listed because **Include existing files** was enabled. |
| **No data** | Empty runlist (zero-byte file or overwritten record). |
| **Unknown** | Filesystem has no `$Bitmap` or state could not be determined. |

#### 5. Details Panel

Click a row's **Name** to inspect it on the right:

- **Select for recovery** checkbox & **Preview / Hex** button (file entries only).
- Name, full path, **Alternate stream** (if ADS), **Link target** (if symlink/junction), type, size, allocated size, record # / sequence, parent record, namespace, created/modified/accessed timestamps.
- Data summary (resident bytes, raw range, or run count), cluster state, flags (Compressed / Encrypted), and the first 12 data runs (LCN + cluster count, or `sparse`).

<img src="../png/09_detail_deleted.png" width="500" alt="Details of a deleted file" />

<img src="../png/10_detail_resident.png" width="500" alt="Details of a resident file" />

#### 6. Recovery Lists (`.txt`) & Scan Persistence (`.scn`)

| Controls | Format | Purpose |
| --- | --- | --- |
| **Save list** / **Load list** | UTF-8 text (`record_no<TAB>size<TAB>path`) | Exports/re-applies checkmarks (saves checked rows, or all visible rows when none are checked). Matches by record #, then full path, then file name. |
| **Save scan (.scn)** / **Load scan (.scn)** | Binary (`BRSCN001`) | Persists the **complete `ScanResult`**: volume path, `BootInfo`, scan statistics, and every `MftEntry` (runs, resident bytes, ADS, symlink targets). Reload multi-hour scans instantly after restart. |

Both use a standard Windows file dialog (`scan.scn` / `recovery_list.txt` are the suggested names); cancelling the dialog does nothing.

#### 7. Recovery Execution & Log Interpretation

1. Tick entries in the table (or in the tree) and set **Output folder** (the folder is created automatically if it does not exist).
2. Click **Recover selected (N)**. The button is enabled only when N > 0 and no other job is running.
3. A progress bar and **Stop recovery** button remain visible throughout recovery; **Stop** cancels the remaining files.

**Select all shown** checks every row that passes the current filters; individual checkboxes in the first column add or remove single entries, and **Clear selection** unchecks everything.

<img src="../png/05_select_all.png" width="500" alt="Select all shown" />

<img src="../png/11_select_one.png" width="500" alt="Single entry selected" />

The output folder may point anywhere except the volume being scanned — when both are on the same drive letter, an amber warning appears above the table (see §2). Pointing it at another volume removes the warning:

<img src="../png/12_output_other.png" width="500" alt="Output folder on another volume" />

> Recovery and preview always read from the **volume path recorded at scan (or `.scn` load) time**, never a subsequently edited text box.

**Log entries**:
- `Recovered: <path> (<size> B, MFT resident data)` — recovered directly from `$MFT`.
- `Recovered: <path> (<size> B) data survival XX.X% [data A / 0xFF B / 0x00 C clusters]` — shows how many clusters contain real data vs. erased `0xFF` / `0x00` (all-erased files trigger a TRIM warning note).
- `Alternate read path recovered data: <path> [<alt>] (N chunks improved)` — an alternate handle (`FILE_FLAG_NO_BUFFERING` or `\\.\PhysicalDriveN`) retrieved data where the buffered handle returned erased blocks.
- `Unreadable chunks N (filled with 0x00): <path>` — chunks that remained unreadable after retries and alternate paths and were filled with the configured fill byte.
- `Recovery finished: success N (<bytes> B) / failed M` — final summary. Per-file lines are written for the first 40 files; the rest are summarized as omitted.

#### 8. Post-Recovery Bad-Sector Files Dialog

Whenever one or more recovered files encounter unreadable chunks, the **Files with bad sectors** dialog opens automatically:

- Lists `[bad_chunks] name`
- **Mark in table**: checks all matching entries in the main table (useful for re-attempting with a higher retry count)
- **Save list**: writes `bad_sector_files.txt` (`bad_chunks<TAB>name`)

---

### 5.2 Carving / Fragment Salvage Tab

<img src="../png/02_carve.png" width="500" alt="Carving / Fragment Salvage tab" />

#### Carving (Known File Types)

Recovers files directly from raw signatures and structure parsers even when filesystem metadata is destroyed.

1. Select the source in **Target** (the same selector as the File Recovery tab).
2. Optionally tick **Scan free clusters only ($Bitmap)** (on by default; turn it off to scan the entire volume; non-NTFS volumes without `$Bitmap` always scan the whole volume).
3. Click **Start carving**; **Stop** cancels it.

Hits are listed with type, offset, size and output name. Click any hit's **Output name** to open it in the Hex Viewer (with image decoding for picture formats), tick the hits you want and click **Recover selected (N)** to write them to the **Output folder**.

##### Built-in Known File Types (24 IDs + Sub-classifications)

Toggle any ID individually in **Settings → Built-in Known File Types (ON / OFF)**.

| ID | Output Extension(s) | Detection / Size Method |
| --- | --- | --- |
| `zip` | `zip`, `docx`, `xlsx`, `pptx`, `jar`, `epub`, `odt` | Local header (`PK\x03\x04`) + EOCD (`PK\x05\x06`), sub-classifies OOXML/JAR/EPUB/ODT and avoids duplicate hits on internal LFHs. |
| `png` | `png` | `\x89PNG\r\n\x1a\n` to `IEND`. |
| `jpg` | `jpg` | `FF D8 FF` to `FF D9` (skips APP1 EXIF embedded thumbnail `FF D9`). |
| `pdf` | `pdf` | `%PDF-` to `%%EOF`. |
| `7z` | `7z` | Header `next_header_offset` + `next_header_size`. |
| `bmp` | `bmp` | Header file-size field. |
| `gif` | `gif` | `GIF87a`/`GIF89a` block walk to `0x3B` trailer. |
| `riff` | `wav`, `avi`, `webp` | `RIFF` size field + form code. |
| `sqlite` | `sqlite` | `SQLite format 3\0`, `page_size × page_count`. |
| `mp4` | `mp4`, `mov`, `heic` | ISO BMFF `ftyp` atom walk. |
| `ole2` | `doc`, `xls`, `ppt`, `ole2` | OLE2 Compound Document (`D0 CF 11 E0 A1 B1 1A E1`). |
| `rar` | `rar` | RAR4 (`Rar!\x1A\x07\x00`) and RAR5 (`Rar!\x1A\x07\x01\x00`). |
| `gz` | `gz` | gzip (`1F 8B 08`). |
| `bz2` | `bz2` | bzip2 (`BZh`). |
| `xz` | `xz` | xz (`FD 7z XZ 00`). |
| `tiff` | `tiff`, `cr2` | TIFF (`II*\0` / `MM\0*`) and Canon CR2 RAW. |
| `psd` | `psd` | Adobe Photoshop (`8BPS`). |
| `flac` | `flac` | FLAC (`fLaC`). |
| `ogg` | `ogg` | Ogg container (`OggS\0`). |
| `mp3` | `mp3` | ID3v2-tagged MP3 (`ID3`). |
| `mkv` | `mkv`, `webm` | Matroska / WebM EBML (`1A 45 DF A3`). |
| `pe` | `exe`, `dll` | Windows PE (`MZ`). |
| `elf` | `elf` | Linux ELF (`\x7FELF`). |
| `pst` | `pst` | Outlook PST (`!BDN`). |

Custom types from `filetypes.txt` / `filetypes.xml` are scanned in the same pass. There is no carved-object size limit: a carved object may extend to the end of the volume.

#### Fragment Salvage (Racing TRIM Erasure)

Searches for a keyword and immediately flushes the surrounding byte window to disk as soon as a match is found:

1. Type a **keyword** (partial filename, text snippet, ZIP member name, etc.).
2. Set **Passes** (`1`–`20`), **Window before (KB)** (`0`–`65536`, default `512`) and **Window after (KB)** (`0`–`131072`, default `4096`).
3. Optionally tick **Also search UTF-16LE** (searches both UTF-8 and UTF-16LE encodings).
4. Click **Fragment salvage start**; **Stop** cancels it.

Saved files are written to the **Output folder** as `salvage_p<pass>_<offset>.bin`, one file per hit window, with no save cap. The log reports each pass (`Pass N/M done: hits X / saved Y`).

---

### 5.3 Disk Tools Tab

<img src="../png/03_disk.png" width="500" alt="Disk Tools tab" />

#### Image Creation (Resumable Multi-Pass & Sector Map)

Creates a byte-for-byte image (`.img` / `.dd` / `.bin`) of the active target.

1. Type or **Browse...** to an **Image file** path on a healthy drive.
2. Optionally tick **Resume from sector map (.smap)** and/or **Multi-pass sub-block retry (64 KiB)**.
3. Click **Create image**; **Stop** cancels it.

- **Resume from sector map (.smap)**: stores chunk status (`0` pending / `1` ok / `2` bad) in `<image>.smap` (`BRSMAP01`), skipping already-succeeded chunks on resume.
- **Multi-pass sub-block retry (64 KiB)**: re-reads any failed 4 MiB chunks from Pass 1 in 64 KiB sub-blocks during Pass 2 (combined with configured retries and alternate raw paths).
- **Use image as target**: loads the image as the active target and enables **Include existing files**.
- **Open Hex Viewer**: opens the active target (disk, volume, image, virtual disk, RAID, or BitLocker) as a raw object in the paged Hex Viewer.

**Recommended two-stage workflow for failing HDDs**:
1. Pass 1: enable **Resume from sector map (.smap)**, disable **Multi-pass**, set **Bad-sector retries = `1`** to capture healthy areas quickly.
2. Pass 2: keep the same output path and `.smap`, enable both **Resume** and **Multi-pass**, raise **Retries = `3`–`5`** to recover remaining bad regions.

#### Software RAID Builder (Collapsible)

- **Level**: `JBOD`, `RAID 0`, `RAID 1`, `RAID 5 (Left-Sym)`, `RAID 5 (Left-Async)`, `RAID 5 (Right-Sym)`, `RAID 5 (Right-Async)`, `RAID 10`.
- **Stripe (KB)**: `4`–`4096` (default `64`).
- **Add disk** / **Add missing** (`MISSING`) / **Clear**. Members are listed in order (`Member #0: ...`).
  - RAID 1 / 10 automatically fail over to healthy mirror members.
  - RAID 5 reconstructs a single `MISSING` member via **XOR parity rebuild**.
- **Use RAID as target**: sets the generated `raid://...` URI as the active target.

<img src="../png/15_raid.png" width="500" alt="Software RAID Builder expanded" />

#### BitLocker Unlock (Collapsible)

- **Target**: encrypted volume or image path (defaults to current target path).
- **Recovery key (48 digits)**: 8 groups of 6 digits (hyphens optional). Validated for length and divisibility by 11 per group.
- **Unlock & use as target**: sets `bitlocker://<path>?key=<48-digits>`. Pure-Rust decryption handles SHA-256 stretching (1,048,576 rounds), AES-CCM VMK/FVEK unwrapping, and AES-XTS / AES-CBC sector decryption.

<img src="../png/16_bitlocker.png" width="500" alt="BitLocker Unlock expanded" />

#### Lost-Partition Scan

1. Select the disk, volume, or image in **Target** and click **Scan partitions** (**Stop** cancels).
2. The list shows candidates found by MBR, EBR (logical partitions), GPT, and boot/superblock signatures (**NTFS, FAT, exFAT, ReFS, Ext, XFS, HFS/HFS+, APFS, ISO9660, BitLocker `-FVE-FS-`**) with `#`, offset, size, kind, source and note.
3. Click a candidate row and then **Use selected partition as target** to apply `path@0xOFFSET+0xSIZE` (the resulting target is shown above the list).

---

### 5.4 Settings Tab

<img src="../png/04_settings.png" width="500" alt="Settings tab" />

- **Language**: live 6-language selector.
- **Output folder**: default recovery destination.
- **Default behaviour**: **Scan free clusters only ($Bitmap)** and **Recreate original folder structure**.
- **Recovery options**:
  - **If a file already exists**: `Rename` (default), `Skip`, `Overwrite`, `Overwrite if older`, `Overwrite if smaller`, `Overwrite if bigger`. Overwrite modes use `OverwriteGuard` to back up the existing file and restore it if writing fails.
  - **Skip files containing bad sectors**.
  - **Bad-sector fill byte**: `00` (default) or `FF`.
  - **Bad-sector retries**: `1`–`20` (default `3`; applies to file recovery, carve recovery, and imaging).
  - **Restore original file attributes (R/H/S/A)**: applies flags via `SetFileAttributesW`.
  - **Restore NTFS Alternate Data Streams (ADS)**: writes `file:stream` directly on NTFS destinations, automatically falling back to `file__stream` on non-ADS filesystems.
- **Built-in Known File Types (ON / OFF)**: 24-format checkbox grid with **Enable all** / **Disable all**.
- **Custom file types (`filetypes.txt`)**: displays loaded count and path, plus **Reload filetypes.txt** (also loads `filetypes.xml` if present alongside the exe).
- **System info**: elevation status (with elevate button if not admin), version, license.

The lower half of the tab holds the custom file type loader, the elevation button, and version / license info:

<img src="../png/17_settings_end.png" width="500" alt="Settings lower half" />

Every change on this tab is written to `settings.txt` immediately.

---

## 6. Paged Hex Viewer & Preview Window

### Opening Methods

1. **File Recovery** tab → Details panel → **Preview / Hex**
2. **Carving** tab → click any hit's **Output name**
3. **Disk Tools** tab → **Open Hex Viewer** (raw disk/image/RAID/BitLocker object)

### Features

- **Image preview**: at offset `0`, decodes PNG / JPEG / BMP / GIF up to **16 MiB** (handles images larger than 64 KiB). Hex/Text views page in 64 KiB windows.
- **Cluster stats**: shows `data / 0xFF / 0x00` cluster counts for the displayed window.
- **Paging & navigation**: **Prev 64 KiB**, **Next 64 KiB**, **Offset** jump (`0x...` hex or decimal bytes), **Sector** jump (512-byte LBA).
- **Background search**: `ASCII`, `UTF-16LE`, or `Hex` mode. **Find next** scans up to **256 MiB** forward from the current position (or previous hit + 1), jumps automatically to the hit page, and highlights the matching 16-byte row in green.
- **Display mode**: **Hex** (offset + hex + ASCII) or **Text** (UTF-8 lossy).
- **Structure templates side pane**:
  - `Auto` (signature detection)
  - `MBR` (signature + 4 partition entries)
  - `GPT` (`EFI PART`, LBAs, entry count/size)
  - `NTFS Boot` (OEM, BPS, SPC, total sectors, `$MFT` LCN, serial)
  - `FAT Boot` (OEM, BPS, SPC, reserved, FAT count)
  - `MFT Record` (record #, seq, flags, used size)
  - `RIFF / AVI` (form, chunk size, LIST)

---

## 7. Custom File Types Reference

Place custom definition files in the same folder as `BurrowRecover.exe` and click **Settings → Reload filetypes.txt** (loads both `filetypes.txt` and `filetypes.xml`).

### 7.1 `filetypes.txt` Format

One format per line (`#` starts a comment):

```text
ext|signature-hex[@offset]|end-hex|description
ext|signature-hex[@offset]|max=<bytes>|description
```

- `ext`: output extension (cannot duplicate another custom entry or shadow a built-in ID).
- `signature-hex[@offset]`: hex bytes with optional separators (whitespace, `,`, `-`, `_`) and optional `0x`/`\x` prefixes. Supports **`??` (or `?`) single-byte wildcards**. `@offset` sets the signature offset from file start (default `0`).
- `end-hex` or `max=<bytes>`: provide an end-marker pattern (wildcards supported) **or** a maximum object size in bytes when no footer exists.
- `description`: optional text.

**Examples**:

```text
# Signature at offset 4 + end marker
myf|DE AD BE EF@4|FF 00 FF|Custom binary format

# Wildcard signature + max length (no end marker required)
zgg|5A ?? 47 47|max=65536|Wildcard header format

# Zero-terminated stream
tlv|54 4C 56 31|00 00 00 00|TLV stream
```

### 7.2 `filetypes.xml` (R-Studio Compatible) Format

```xml
<FileTypes>
  <FileType>
    <Extension>zgg</Extension>
    <Signature offset="0">5A ?? 47 47</Signature>
    <End>FF 00</End>
    <Size>65536</Size>
    <Description>R-Studio style custom format</Description>
  </FileType>
</FileTypes>
```

- Specify `<End>`, `<Size>`, or both.
- `<Signature offset="N">` sets the signature start offset (default `0`).
- Both `??` and `\xNN` wildcards are supported.

---

## 8. `settings.txt` Full Reference

Stored as UTF-8 `key=value` lines in `settings.txt` next to `BurrowRecover.exe`. Values containing `=` (folder names, salvage keywords) are preserved verbatim. The file is rewritten whenever a setting changes and on exit; unknown keys are ignored and missing keys use the defaults below.

| Key | Default | Values / Description |
| --- | --- | --- |
| `Language` | `Japanese` | `Japanese` / `English` / `ChineseSimp` / `ChineseTrad` / `French` / `Spanish` |
| `OutDir` | `%USERPROFILE%\Downloads\recovered` | Default output folder for recovered files and salvaged fragments |
| `PreserveTree` | `true` | `true` / `false` — recreate original folder tree below `OutDir` |
| `CarveFreeOnly` | `true` | `true` / `false` — restrict carving & salvage to free clusters |
| `SalvageNeedle` | *(empty)* | Last fragment salvage keyword |
| `SalvagePasses` | `3` | `1`–`20` — number of salvage passes |
| `SalvageBeforeKB` | `512` | `0`–`65536` — bytes before hit (KB) |
| `SalvageAfterKB` | `4096` | `0`–`131072` — bytes after hit (KB) |
| `SalvageUtf16` | `true` | `true` / `false` — also search UTF-16LE |
| `NameConflict` | `rename` | `rename` / `skip` / `overwrite` / `older` / `smaller` / `bigger` |
| `SkipBadFiles` | `false` | `true` / `false` — skip files with unreadable sectors |
| `BadFill` | `00` | `00` / `FF` — fill byte for unreadable chunks |
| `BadRetries` | `3` | `1`–`20` — retry attempts per unreadable chunk |
| `RestoreAttributes` | `true` | `true` / `false` — restore R/H/S/A file attributes |
| `RestoreAds` | `true` | `true` / `false` — restore NTFS Alternate Data Streams |
| `DisabledTypes` | *(empty)* | Comma-separated built-in type IDs to disable (e.g. `pe,elf,pst`) |
| `ImageOut` | `<OutDir>\volume.img` | Default destination image file path |
| `IncludeExisting` | `false` | `true` / `false` — include non-deleted files in scans |
| `IncludeAds` | `false` | `true` / `false` — include NTFS ADS entries in scans |

---

## 9. Command-Line Verification & Benchmark Modes

All CLI modes require administrator elevation.

| Mode | Arguments | Purpose |
| --- | --- | --- |
| `--probe` | `<volume> [out-file]` | Full scan (metadata + whole volume) plus recovery of the largest deleted file with survival report. |
| `--full-scan` | `<volume> [out-file]` | Full scan only; flushes progress every 30 s and outputs record, entry, and raw-hit statistics. |
| `--deep-sample` | `<volume> <MiB> [out-file]` | Benchmarks the whole-volume pass on the first `<MiB>` megabytes and estimates full-volume duration. |
| `--io-sample` | `<volume> <MiB> [out-file]` | Benchmarks raw sequential read throughput (GB/s). |

```bat
BurrowRecover.exe --io-sample D: 512 io_result.txt
BurrowRecover.exe --deep-sample D: 512 deep_result.txt
BurrowRecover.exe --full-scan D: scan_log.txt
BurrowRecover.exe --probe D: probe_log.txt
```

Because the full-volume pass is mandatory, `--probe` and `--full-scan` take as long as a GUI scan on large drives.

---

## 10. Recovery Playbooks by Scenario

### Scenario 1: Freshly Deleted NTFS Files (HDD / SSD)
1. On SSDs, stop writes immediately. If you know part of a critical filename or text string, run **Fragment salvage** first (`UTF-16LE` on, 3–5 passes).
2. On **File Recovery**, select the volume and click **Start scan**.
3. Save the completed scan via **Save scan (.scn)** to another drive.
4. Narrow down using wildcard filters (`*.docx;*.pdf`) or the left tree (**Folders** / **Extra Found Files**), inspect candidates with **Preview / Hex**, then recover to **another volume** and verify survival ratios in the log.

### Scenario 2: RAW / Formatted / Lost Partitions
1. Open **Disk Tools**, select the physical disk (`\\.\PhysicalDriveN`) or image, and click **Scan partitions**.
2. Pick the matching MBR, EBR, GPT, or filesystem signature hit and click **Use selected partition as target** (`path@0xOFFSET+0xSIZE`).
3. Switch to **File Recovery**, confirm **Include existing files** is checked, and click **Start scan**.

### Scenario 3: Pre-Deletion Recovery from VSS Shadow Copies
1. Select `[VSS] ShadowCopyN` in the target dropdown (**Include existing files** turns on automatically).
2. Run **Start scan**, browse **Existing** or the folder tree, and recover to another volume.

### Scenario 4: Failing Drive with Bad Sectors
1. In **Settings**, set **Bad-sector retries = `1`**.
2. In **Disk Tools**, pick an image path on a healthy drive, enable **Resume from sector map (.smap)**, leave **Multi-pass** off, and run Pass 1.
3. Raise **Retries = `3`–`5`**, keep the same image path and `.smap`, enable **both Resume and Multi-pass**, and run Pass 2 (64 KiB sub-block retries on bad chunks only).
4. Click **Use image as target**, then scan and recover from the image. Export any entries reported by the **Files with bad sectors** dialog.

### Scenario 5: Degraded RAID 5, Virtual Disks (VHDX/VMDK) & BitLocker
- **Virtual disks**: enter a `.vhd`, `.vhdx`, or `.vmdk` path directly as the target.
- **Degraded RAID 5**: open **Disk Tools → Software RAID Builder**, pick the level and stripe size, add disks in order using **Add missing** (`MISSING`) for the failed drive, and click **Use RAID as target**.
- **BitLocker**: open **Disk Tools → BitLocker Unlock**, supply the target and 48-digit recovery password, click **Unlock & use as target**, and scan normally.

---

## 11. Troubleshooting & FAQ

| Issue | Cause & Resolution |
| --- | --- |
| **Missing administrator rights / cannot open volume** | Click **Restart as administrator** and accept the UAC prompt. |
| **Survival rate `0.0%` (recovered file is all zeros/corrupt)** | All clusters read as `0x00`/`0xFF` — likely erased by SSD TRIM or overwritten. Check VSS snapshots or backups. |
| **ADS file saved as `file__stream`** | Automatic fallback when the output volume does not support NTFS ADS (e.g. exFAT/FAT32). Recover to an NTFS volume to keep native `file:stream` streams. |
| **Invalid BitLocker recovery password error** | Ensure the key has **48 digits (8 groups of 6)** and each group is **divisible by 11**. |
| **Saving a multi-hour scan for later** | Click **Save scan (.scn)** right after scanning; reload it anytime with **Load scan (.scn)**. |
| **Hit cap 2,000,000 reached** | Disable unneeded built-in types (e.g. `pe`, `mp3`, `gz`) in **Settings → Built-in Known File Types** and re-scan to reduce false positives. |
| **Changes to `filetypes.txt` / `filetypes.xml` not applied** | Place files next to `BurrowRecover.exe` and click **Settings → Reload filetypes.txt**. Parse errors appear in the bottom log (up to 5 lines). |
