//! Synthetic filesystem tests for the non-NTFS engines: FAT16 (with deleted
//! LFN + subdirectory), exFAT (deleted entry sets), Ext2/3/4 (deleted inodes
//! with direct block runs + directory name lookup) and APFS raw file search.

use std::sync::atomic::AtomicBool;

use burrowrecover::fsdetect::{self, FsKind};
use burrowrecover::recover;
use burrowrecover::scan::{self, ScanOptions};

fn put_u16(img: &mut [u8], off: usize, v: u16) {
    img[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(img: &mut [u8], off: usize, v: u32) {
    img[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(img: &mut [u8], off: usize, v: u64) {
    img[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

// ============================================================ FAT16

fn fat_lfn_entry(units_in: &[u16], seq: u8, deleted: bool) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = if deleted { 0xE5 } else { seq };
    let mut units = [0u16; 13];
    for (i, &u) in units_in.iter().enumerate().take(13) {
        units[i] = u;
    }
    for i in 0..5 {
        e[1 + i * 2..3 + i * 2].copy_from_slice(&units[i].to_le_bytes());
    }
    for i in 0..6 {
        e[14 + i * 2..16 + i * 2].copy_from_slice(&units[5 + i].to_le_bytes());
    }
    for i in 0..2 {
        e[28 + i * 2..30 + i * 2].copy_from_slice(&units[11 + i].to_le_bytes());
    }
    e[11] = 0x0F;
    e
}

fn fat_short(name11: &[u8; 11], attr: u8, cluster: u16, size: u32, deleted: bool) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name11);
    if deleted {
        e[0] = 0xE5;
    }
    e[11] = attr;
    put_u16(&mut e, 14, 0x6000);
    put_u16(&mut e, 16, 0x5021);
    put_u16(&mut e, 20, 0);
    put_u16(&mut e, 22, 0x6000);
    put_u16(&mut e, 24, 0x5021);
    put_u16(&mut e, 26, cluster);
    put_u32(&mut e, 28, size);
    e
}

#[test]
fn fat16_scan_and_recover() {
    let dir = std::env::temp_dir().join(format!("wdr_fat_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("fat16.img");
    let mut img = vec![0u8; 8192 * 512];

    // boot sector
    let b = &mut img[0..512];
    b[0] = 0xEB;
    b[1] = 0x3C;
    b[2] = 0x90;
    b[3..11].copy_from_slice(b"MSDOS5.0");
    put_u16(b, 11, 512);
    b[13] = 1; // sectors per cluster
    put_u16(b, 14, 1); // reserved
    b[16] = 1; // num fats
    put_u16(b, 17, 512); // root entries
    put_u16(b, 19, 8192); // total sectors 16
    b[21] = 0xF8;
    put_u16(b, 22, 32); // fat size sectors
    b[54..62].copy_from_slice(b"FAT16   ");
    b[510] = 0x55;
    b[511] = 0xAA;

    // FAT at sector 1 (16-bit entries): cluster 0/1 reserved, cluster 200 (SUBDIR) EOC
    let fat_off = 512usize;
    put_u16(&mut img, fat_off + 0, 0xFFF8);
    put_u16(&mut img, fat_off + 2, 0xFFFF);
    put_u16(&mut img, fat_off + 200 * 2, 0xFFFF);

    // root directory at sector 33, length 32 sectors
    let root_off = 33 * 512;
    let mut rp = root_off;
    let long_name = "Very Long Deleted File.txt";
    let units: Vec<u16> = long_name.encode_utf16().collect();
    let part1 = &units[0..13.min(units.len())];
    let part2 = if units.len() > 13 { &units[13..] } else { &[] };
    // LFN entries are stored in reverse order (highest sequence first).
    let e2 = fat_lfn_entry(part2, 0x42, true);
    img[rp..rp + 32].copy_from_slice(&e2);
    rp += 32;
    let e1 = fat_lfn_entry(part1, 0x01, true);
    img[rp..rp + 32].copy_from_slice(&e1);
    rp += 32;
    let short = fat_short(b"VERYLO~1TXT", 0x20, 100, 3000, true);
    img[rp..rp + 32].copy_from_slice(&short);
    rp += 32;
    let subdir = fat_short(b"SUBDIR     ", 0x10, 200, 0, false);
    img[rp..rp + 32].copy_from_slice(&subdir);

    // SUBDIR cluster 200: sector 65 + (200-2) = 263
    let sub_off = (65 + (200 - 2)) * 512;
    let mut sp = sub_off;
    let inner = fat_short(b"INNER   BIN", 0x20, 300, 1000, true);
    img[sp..sp + 32].copy_from_slice(&inner);
    sp += 32;
    let _ = sp;

    // deleted file data: clusters 100..105 (sectors 163..168), 6*512 = 3072 bytes
    let data_sec = 65 + (100 - 2);
    let pat1: Vec<u8> = (0..3072).map(|i| (i % 251) as u8 + 1).collect();
    img[data_sec * 512..data_sec * 512 + 3072].copy_from_slice(&pat1);
    // inner file data: clusters 300..301 (sectors 363..364)
    let inner_sec = 65 + (300 - 2);
    let pat2: Vec<u8> = (0..1024).map(|i| (i % 199) as u8 + 20).collect();
    img[inner_sec * 512..inner_sec * 512 + 1024].copy_from_slice(&pat2);

    std::fs::write(&img_path, &img).unwrap();
    let p = img_path.to_str().unwrap();
    let cancel = AtomicBool::new(false);

    let det = fsdetect::detect(&fsdetect::open_any(p).unwrap().0).unwrap();
    assert_eq!(det.kind, FsKind::Fat);

    let res = scan::scan_volume(p, &ScanOptions::default(), &cancel, &|_| {}).unwrap();
    let names: Vec<&str> = res.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"Very Long Deleted File.txt"),
        "names={:?}",
        names
    );
    assert!(names.contains(&"_NNER.BIN"), "names={:?}", names);

    let long = res
        .entries
        .iter()
        .find(|e| e.name == "Very Long Deleted File.txt")
        .unwrap();
    assert_eq!(long.size, 3000);
    assert_eq!(long.full_path, "Very Long Deleted File.txt");
    assert!(!long.runs.is_empty());

    let inner = res.entries.iter().find(|e| e.name == "_NNER.BIN").unwrap();
    assert_eq!(inner.full_path, "SUBDIR\\_NNER.BIN");
    assert_eq!(inner.size, 1000);

    let out = dir.join("out");
    let sel: Vec<_> = res
        .entries
        .iter()
        .filter(|e| !e.is_dir && e.size > 0)
        .cloned()
        .collect();
    let rep = recover::recover_entries(p, &sel, &out, false, &recover::RecoverOptions::default(), &cancel, &|_| {}).unwrap();
    assert!(rep.errors.is_empty(), "errors={:?}", rep.errors);
    let f1 = rep
        .files
        .iter()
        .find(|f| f.name == "Very Long Deleted File.txt")
        .unwrap();
    let got = std::fs::read(&f1.path).unwrap();
    assert_eq!(got.len(), 3000);
    assert_eq!(got.as_slice(), &pat1[..3000]);
    let f2 = rep.files.iter().find(|f| f.name == "_NNER.BIN").unwrap();
    let got2 = std::fs::read(&f2.path).unwrap();
    assert_eq!(got2.len(), 1000);
    assert_eq!(got2.as_slice(), &pat2[..1000]);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================ exFAT

fn exfat_set(
    out: &mut Vec<u8>,
    deleted: bool,
    attr: u16,
    first_cluster: u32,
    data_len: u64,
    name: &str,
) {
    let units: Vec<u16> = name.encode_utf16().collect();
    let n_names = (units.len() + 14) / 15;
    let inuse: u8 = if deleted { 0 } else { 0x80 };
    let mut file = [0u8; 32];
    file[0] = 0x05 | inuse;
    file[1] = (1 + n_names) as u8;
    put_u16(&mut file, 4, attr);
    let ts: u32 = (0x5021u32 << 16) | 0x6000u32;
    put_u32(&mut file, 8, ts);
    put_u32(&mut file, 12, ts);
    out.extend_from_slice(&file);
    let mut stream = [0u8; 32];
    stream[0] = 0x40 | inuse;
    stream[3] = units.len() as u8;
    put_u64(&mut stream, 8, data_len);
    put_u32(&mut stream, 20, first_cluster);
    put_u64(&mut stream, 24, data_len);
    out.extend_from_slice(&stream);
    for k in 0..n_names {
        let mut ne = [0u8; 32];
        ne[0] = 0x41 | inuse;
        for i in 0..15 {
            let idx = k * 15 + i;
            let u: u16 = if idx < units.len() { units[idx] } else { 0 };
            put_u16(&mut ne, 2 + i * 2, u);
        }
        out.extend_from_slice(&ne);
    }
}

#[test]
fn exfat_scan_and_recover() {
    let dir = std::env::temp_dir().join(format!("wdr_exfat_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("exfat.img");
    let mut img = vec![0u8; 4096 * 512];

    let b = &mut img[0..512];
    b[0] = 0xEB;
    b[1] = 0x76;
    b[2] = 0x90;
    b[3..11].copy_from_slice(b"EXFAT   ");
    put_u64(b, 72, 4096); // volume length sectors
    put_u32(b, 80, 24); // fat offset
    put_u32(b, 84, 32); // fat length
    put_u32(b, 88, 128); // cluster heap offset
    put_u32(b, 92, 3968); // cluster count
    put_u32(b, 96, 2); // root cluster
    put_u32(b, 100, 0x1234_5678);
    put_u16(b, 104, 0x0100);
    b[108] = 9;
    b[109] = 0;
    b[110] = 1;
    b[111] = 0x80;
    b[510] = 0x55;
    b[511] = 0xAA;

    // FAT at sector 24: root cluster 2 and SUBDIR cluster 3 are EOC
    let fat_off = 24 * 512;
    put_u32(&mut img, fat_off + 2 * 4, 0xFFFF_FFFF);
    put_u32(&mut img, fat_off + 3 * 4, 0xFFFF_FFFF);

    // root directory (cluster 2 -> sector 128)
    let mut root = Vec::new();
    exfat_set(&mut root, true, 0x20, 10, 1500, "deleted exfat file.bin");
    exfat_set(&mut root, false, 0x10, 3, 0, "SUBDIR");
    img[128 * 512..128 * 512 + root.len()].copy_from_slice(&root);

    // SUBDIR (cluster 3 -> sector 129)
    let mut sub = Vec::new();
    exfat_set(&mut sub, true, 0x20, 20, 600, "inner.txt");
    img[129 * 512..129 * 512 + sub.len()].copy_from_slice(&sub);

    // deleted file data: clusters 10..12 -> sectors 136,137,138 (1536 bytes)
    let pat1: Vec<u8> = (0..1536).map(|i| (i % 241) as u8 + 3).collect();
    img[136 * 512..136 * 512 + 1536].copy_from_slice(&pat1);
    // inner data: clusters 20..21 -> sectors 146,147 (1024 bytes)
    let pat2: Vec<u8> = (0..1024).map(|i| (i % 109) as u8 + 50).collect();
    img[146 * 512..146 * 512 + 1024].copy_from_slice(&pat2);

    std::fs::write(&img_path, &img).unwrap();
    let p = img_path.to_str().unwrap();
    let cancel = AtomicBool::new(false);

    let det = fsdetect::detect(&fsdetect::open_any(p).unwrap().0).unwrap();
    assert_eq!(det.kind, FsKind::ExFat);

    let res = scan::scan_volume(p, &ScanOptions::default(), &cancel, &|_| {}).unwrap();
    let names: Vec<&str> = res.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"deleted exfat file.bin"), "names={:?}", names);
    assert!(names.contains(&"inner.txt"), "names={:?}", names);

    let f = res
        .entries
        .iter()
        .find(|e| e.name == "deleted exfat file.bin")
        .unwrap();
    assert_eq!(f.size, 1500);
    assert_eq!(f.full_path, "deleted exfat file.bin");
    let inner = res.entries.iter().find(|e| e.name == "inner.txt").unwrap();
    assert_eq!(inner.full_path, "SUBDIR\\inner.txt");

    let out = dir.join("out");
    let sel: Vec<_> = res
        .entries
        .iter()
        .filter(|e| !e.is_dir && e.size > 0)
        .cloned()
        .collect();
    let rep = recover::recover_entries(p, &sel, &out, false, &recover::RecoverOptions::default(), &cancel, &|_| {}).unwrap();
    assert!(rep.errors.is_empty(), "errors={:?}", rep.errors);
    let rf = rep
        .files
        .iter()
        .find(|x| x.name == "deleted exfat file.bin")
        .unwrap();
    let got = std::fs::read(&rf.path).unwrap();
    assert_eq!(got.len(), 1500);
    assert_eq!(got.as_slice(), &pat1[..1500]);
    let ri = rep.files.iter().find(|x| x.name == "inner.txt").unwrap();
    let got2 = std::fs::read(&ri.path).unwrap();
    assert_eq!(got2.len(), 600);
    assert_eq!(got2.as_slice(), &pat2[..600]);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================ Ext2/3/4

fn ext_inode(
    img: &mut [u8],
    table_off: usize,
    index: usize,
    mode: u16,
    size: u32,
    dtime: u32,
    mtime: u32,
    blocks: &[u32],
    blocks_lo: u32,
    links: u16,
) {
    let off = table_off + index * 128;
    let e = &mut img[off..off + 128];
    put_u16(e, 0, mode);
    put_u32(e, 4, size);
    put_u32(e, 8, mtime);
    put_u32(e, 12, mtime);
    put_u32(e, 16, mtime);
    put_u32(e, 20, dtime);
    put_u16(e, 26, links);
    put_u32(e, 28, blocks_lo);
    for (i, b) in blocks.iter().enumerate().take(15) {
        put_u32(e, 0x28 + i * 4, *b);
    }
}

#[test]
fn ext_scan_and_recover() {
    let dir = std::env::temp_dir().join(format!("wdr_ext_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("ext.img");
    let mut img = vec![0u8; 4096 * 1024];

    // superblock at 1024
    put_u16(&mut img, 1024 + 0x38, 0xEF53);
    put_u32(&mut img, 1024 + 0, 128); // inodes count
    put_u32(&mut img, 1024 + 4, 4096); // blocks count
    put_u32(&mut img, 1024 + 20, 1); // first data block
    put_u32(&mut img, 1024 + 24, 0); // log block size -> 1024
    put_u32(&mut img, 1024 + 32, 4096); // blocks per group
    put_u32(&mut img, 1024 + 40, 128); // inodes per group
    put_u32(&mut img, 1024 + 76, 1); // rev level
    put_u16(&mut img, 1024 + 88, 128); // inode size
    // group desc table at block 2 (offset 2048): inode table block = 5
    put_u32(&mut img, 2048 + 8, 5);
    let table_off = 5 * 1024;

    // root inode #2 (index 1): directory, one block at 30
    ext_inode(&mut img, table_off, 1, 0x41ED, 1024, 0, 1690000000, &[30], 2, 2);
    // deleted inode #10: regular, 1500 bytes, blocks 40 and 41
    ext_inode(
        &mut img,
        table_off,
        9,
        0x81A4,
        1500,
        1700000000,
        1690000000,
        &[40, 41],
        4,
        0,
    );
    // deleted inode #11: regular, 500 bytes, block 42, no directory entry
    ext_inode(
        &mut img,
        table_off,
        10,
        0x81A4,
        500,
        1700000001,
        1690000001,
        &[42],
        2,
        0,
    );

    // directory data block 30
    let d = &mut img[30 * 1024..31 * 1024];
    // "." entry
    put_u32(d, 0, 2);
    put_u16(d, 4, 12);
    d[6] = 1;
    d[7] = 2;
    d[8] = b'.';
    // ".." entry
    put_u32(d, 12, 2);
    put_u16(d, 16, 12);
    d[18] = 2;
    d[19] = 2;
    d[20] = b'.';
    d[21] = b'.';
    // "deleted.bin" -> inode 10
    let name = b"deleted.bin";
    put_u32(d, 24, 10);
    put_u16(d, 28, (1024 - 24) as u16);
    d[30] = name.len() as u8;
    d[31] = 1;
    d[32..32 + name.len()].copy_from_slice(name);

    // file data blocks 40/41 (offsets 40960, 41984) and block 42 (43008)
    let pat1: Vec<u8> = (0..2048).map(|i| (i % 233) as u8 + 5).collect();
    img[40 * 1024..42 * 1024].copy_from_slice(&pat1);
    let pat2: Vec<u8> = (0..500).map(|i| (i % 173) as u8 + 30).collect();
    img[42 * 1024..42 * 1024 + 500].copy_from_slice(&pat2);

    std::fs::write(&img_path, &img).unwrap();
    let p = img_path.to_str().unwrap();
    let cancel = AtomicBool::new(false);

    let det = fsdetect::detect(&fsdetect::open_any(p).unwrap().0).unwrap();
    assert_eq!(det.kind, FsKind::Ext);

    let res = scan::scan_volume(p, &ScanOptions::default(), &cancel, &|_| {}).unwrap();
    let names: Vec<&str> = res.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"deleted.bin"), "names={:?}", names);
    assert!(
        names.contains(&"deleted_inode_11.bin"),
        "names={:?}",
        names
    );

    let d1 = res.entries.iter().find(|e| e.name == "deleted.bin").unwrap();
    assert_eq!(d1.size, 1500);
    assert_eq!(d1.full_path, "deleted.bin");
    assert_eq!(d1.runs.len(), 1, "contiguous blocks must merge: {:?}", d1.runs);
    assert_eq!(d1.runs[0].lcn, Some(40));
    assert_eq!(d1.runs[0].clusters, 2);

    let out = dir.join("out");
    let rep = recover::recover_entries(p, &res.entries, &out, false, &recover::RecoverOptions::default(), &cancel, &|_| {}).unwrap();
    assert!(rep.errors.is_empty(), "errors={:?}", rep.errors);
    let f1 = rep.files.iter().find(|f| f.name == "deleted.bin").unwrap();
    let got = std::fs::read(&f1.path).unwrap();
    assert_eq!(got.len(), 1500);
    assert_eq!(got.as_slice(), &pat1[..1500]);
    let f2 = rep
        .files
        .iter()
        .find(|f| f.name == "deleted_inode_11.bin")
        .unwrap();
    let got2 = std::fs::read(&f2.path).unwrap();
    assert_eq!(got2.as_slice(), &pat2[..500]);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================ APFS raw fallback

#[test]
fn apfs_raw_file_search_recovers_png() {
    let dir = std::env::temp_dir().join(format!("wdr_apfs_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("apfs.img");
    let mut img = vec![0u8; 64 * 4096];
    // APFS container superblock magic NXSB at offset 32
    img[32..36].copy_from_slice(b"NXSB");
    put_u32(&mut img, 36, 4096); // block size
    put_u64(&mut img, 40, 64); // block count

    // minimal PNG at offset 8192 (61 bytes)
    let mut png: Vec<u8> = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0u8; 13]);
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(&4u32.to_be_bytes());
    png.extend_from_slice(b"IDAT");
    png.extend_from_slice(&[1, 2, 3, 4]);
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    assert_eq!(png.len(), 61);
    img[8192..8192 + png.len()].copy_from_slice(&png);

    std::fs::write(&img_path, &img).unwrap();
    let p = img_path.to_str().unwrap();
    let cancel = AtomicBool::new(false);

    let det = fsdetect::detect(&fsdetect::open_any(p).unwrap().0).unwrap();
    assert_eq!(det.kind, FsKind::Apfs);

    let res = scan::scan_volume(p, &ScanOptions::default(), &cancel, &|_| {}).unwrap();
    assert!(!res.entries.is_empty(), "raw search must find the PNG");
    let e = res
        .entries
        .iter()
        .find(|e| e.name.contains("png"))
        .expect("PNG raw hit");
    assert_eq!(e.byte_start, Some(8192));
    assert_eq!(e.size, 61);

    let out = dir.join("out");
    let rep = recover::recover_entries(p, &[e.clone()], &out, false, &recover::RecoverOptions::default(), &cancel, &|_| {}).unwrap();
    assert!(rep.errors.is_empty(), "errors={:?}", rep.errors);
    let got = std::fs::read(&rep.files[0].path).unwrap();
    assert_eq!(got.len(), 61);
    assert_eq!(got, png);

    let _ = std::fs::remove_dir_all(&dir);
}
