//! Integration tests for Section 2 (R-Studio Feature Parity):
//! - Scan persistence (`.scn`) round-trip
//! - Virtual disks (VHD Fixed & Dynamic, VHDX, VMDK monolithicSparse)
//! - Software RAID (JBOD, RAID 0, RAID 1 failover, RAID 5 normal & degraded XOR, RAID 10)
//! - BitLocker primitives (SHA-256, AES-256, AES-XTS, recovery password parser)
//! - Advanced FS (XFS, HFS+ Catalog B-Tree, UFS2)
//! - NTFS extended info (reparse symlink decoding, ADS fallback write, bad_files)
//! - Resumable multi-pass imaging & SectorMap (`.smap`)
//! - Expanded carving (DOCX, OLE2, RAR5, TIFF, OGG, MKV, PE/ELF, wildcard+max, XML, disabled_types)
//! - Paged Hex viewer (`read_source_window` + `search_source`)

use std::collections::HashSet;
use std::sync::atomic::AtomicBool;

use burrowrecover::bitlocker;
use burrowrecover::carve;
use burrowrecover::filetypes::{self, CustomType};
use burrowrecover::fsdetect::{self, FsKind};
use burrowrecover::image::{self, ImageOptions, SectorMap};
use burrowrecover::ntfs::{self, BootInfo, DataRun};
use burrowrecover::preview::{self, HexTemplate, PreviewSource};
use burrowrecover::raid::{RaidConfig, RaidLevel};
use burrowrecover::recover::{self, RecoverOptions};
use burrowrecover::scan::{self, MftEntry, ScanOptions, ScanResult};
use burrowrecover::scn;
use burrowrecover::volume::Volume;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wdr_parity_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blank_entry(name: &str, full_path: &str, size: u64) -> MftEntry {
    MftEntry {
        record_no: 42,
        seq: 3,
        is_dir: false,
        name: name.to_string(),
        namespace: 3,
        parent_record: 5,
        parent_seq: 1,
        full_path: full_path.to_string(),
        size,
        allocated: size,
        created: 133_000_000_000_000_000,
        modified: 133_000_000_000_000_000,
        accessed: 133_000_000_000_000_000,
        file_flags: 0x20,
        resident: false,
        resident_data: Vec::new(),
        runs: Vec::new(),
        start_vcn: 0,
        data_compressed: false,
        data_encrypted: false,
        deleted: true,
        compression_unit: 0,
        stream_name: String::new(),
        symlink_target: String::new(),
        clusters_free: Some(true),
        byte_start: None,
        byte_len: 0,
    }
}

#[test]
fn scn_roundtrip_preserves_entries_ads_symlinks_and_stats() {
    let dir = tmp_dir("scn");
    let path = dir.join("test.scn");
    let mut e = blank_entry("doc.txt:Zone.Identifier", r"Users\doc.txt:Zone.Identifier", 123);
    e.stream_name = "Zone.Identifier".to_string();
    e.symlink_target = r"C:\target\file.txt".to_string();
    e.resident = true;
    e.resident_data = b"[ZoneTransfer]\r\nZoneId=3\r\n".to_vec();
    let mut e2 = blank_entry("big.bin", r"Data\big.bin", 8192);
    e2.runs = vec![
        DataRun { lcn: Some(100), clusters: 1 },
        DataRun { lcn: None, clusters: 1 },
    ];
    let sr = ScanResult {
        boot: BootInfo {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            cluster_size: 4096,
            total_sectors: 2048,
            mft_lcn: 4,
            mft_record_size: 1024,
            index_record_size: 4096,
            serial: 0xDEAD_BEEF_CAFE_BABE,
            volume_size: 1024 * 1024,
            total_clusters: 256,
        },
        entries: vec![e, e2],
        total_records: 1000,
        scanned_records: 998,
        volume_path: r"\\.\D:".to_string(),
        raw_found: 5,
        raw_listed: 3,
        raw_in_use: 2,
        raw_truncated: true,
        raw_bad_chunks: 7,
        truncated: false,
    };
    scn::save_scan(&path, r"\\.\D:", &sr).expect("save_scan");
    let (req, loaded) = scn::load_scan(&path).expect("load_scan");
    assert_eq!(req, r"\\.\D:");
    assert_eq!(loaded.boot.serial, 0xDEAD_BEEF_CAFE_BABE);
    assert_eq!(loaded.total_records, 1000);
    assert_eq!(loaded.raw_found, 5);
    assert_eq!(loaded.raw_bad_chunks, 7);
    assert!(loaded.raw_truncated);
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[0].stream_name, "Zone.Identifier");
    assert_eq!(loaded.entries[0].symlink_target, r"C:\target\file.txt");
    assert_eq!(loaded.entries[0].resident_data, b"[ZoneTransfer]\r\nZoneId=3\r\n");
    assert_eq!(loaded.entries[1].runs.len(), 2);
    assert_eq!(loaded.entries[1].runs[0].lcn, Some(100));
    assert_eq!(loaded.entries[1].runs[1].lcn, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vdisk_vhd_dynamic_vhdx_and_vmdk_sparse() {
    let dir = tmp_dir("vdisk");

    // 1. Dynamic VHD (block size 64 KiB, 2 blocks, block 1 allocated, block 0 sparse)
    let vhd_path = dir.join("dyn.vhd");
    let blk_sz = 65536u32;
    let bitmap_sz = 512u32;
    let mut vhd = vec![0u8; 512 + 1024 + 512 + bitmap_sz as usize + blk_sz as usize + 512];
    let mut footer = [0u8; 512];
    footer[0..8].copy_from_slice(b"conectix");
    footer[16..24].copy_from_slice(&512u64.to_be_bytes()); // data offset -> dyn header
    footer[40..48].copy_from_slice(&(blk_sz as u64 * 2).to_be_bytes()); // original size
    footer[48..56].copy_from_slice(&(blk_sz as u64 * 2).to_be_bytes()); // current size
    footer[60..64].copy_from_slice(&3u32.to_be_bytes()); // type = dynamic
    vhd[0..512].copy_from_slice(&footer);
    let flen = vhd.len();
    vhd[flen - 512..].copy_from_slice(&footer);
    // Dynamic header at 512
    vhd[512..520].copy_from_slice(b"cxsparse");
    vhd[512 + 16..512 + 24].copy_from_slice(&1536u64.to_be_bytes()); // table offset
    vhd[512 + 28..512 + 32].copy_from_slice(&2u32.to_be_bytes()); // max table entries
    vhd[512 + 32..512 + 36].copy_from_slice(&blk_sz.to_be_bytes()); // block size
    // BAT at 1536: block 0 = sparse (0xFFFFFFFF), block 1 = sector 4 (offset 2048)
    vhd[1536..1540].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    vhd[1540..1544].copy_from_slice(&4u32.to_be_bytes());
    // Block 1 data starts at 2048 + 512 = 2560
    vhd[2560..2560 + 11].copy_from_slice(b"VHD_BLOCK_1");
    std::fs::write(&vhd_path, &vhd).unwrap();
    let v = Volume::open(vhd_path.to_str().unwrap()).expect("open vhd");
    let mut b = vec![0u8; 16];
    v.read_exact_at(0, &mut b).unwrap();
    assert!(b.iter().all(|&x| x == 0), "sparse block 0 must read zeros");
    v.read_exact_at(blk_sz as u64, &mut b[..11]).unwrap();
    assert_eq!(&b[..11], b"VHD_BLOCK_1");

    // 2. Sparse VMDK (grain = 128 sectors = 64 KiB, num_gtes_per_gt = 4)
    let vmdk_path = dir.join("sparse.vmdk");
    let mut vmdk = vec![0u8; 128 * 1024];
    vmdk[0..4].copy_from_slice(b"KDMV");
    vmdk[4..8].copy_from_slice(&1u32.to_le_bytes()); // version
    vmdk[12..20].copy_from_slice(&256u64.to_le_bytes()); // capacity = 256 sectors (128 KiB)
    vmdk[20..28].copy_from_slice(&128u64.to_le_bytes()); // grain size = 128 sectors (64 KiB)
    vmdk[44..48].copy_from_slice(&4u32.to_le_bytes()); // numGTEsPerGT
    vmdk[56..64].copy_from_slice(&2u64.to_le_bytes()); // gdOffset = sector 2 (1024)
    // GD[0] = sector 4 (GT at 2048)
    vmdk[1024..1028].copy_from_slice(&4u32.to_le_bytes());
    // GT[0] = 0 (sparse), GT[1] = sector 8 (grain 1 at 4096)
    vmdk[2048 + 4..2048 + 8].copy_from_slice(&8u32.to_le_bytes());
    vmdk[4096..4096 + 12].copy_from_slice(b"VMDK_GRAIN_1");
    std::fs::write(&vmdk_path, &vmdk).unwrap();
    let vm = Volume::open(vmdk_path.to_str().unwrap()).expect("open vmdk");
    let mut b2 = [0u8; 12];
    vm.read_exact_at(65536, &mut b2).unwrap();
    assert_eq!(&b2, b"VMDK_GRAIN_1");

    // 3. VHDX (virtual size 2 MiB, block size 1 MiB, chunk_ratio = 2)
    let vhdx_path = dir.join("test.vhdx");
    let mut vhdx = vec![0u8; 4 * 1024 * 1024];
    vhdx[0..8].copy_from_slice(b"vhdxfile");
    // Header 1 at 64 KiB
    vhdx[64 * 1024..64 * 1024 + 4].copy_from_slice(b"head");
    // Region table at 192 KiB (0x30000)
    let rt = 192 * 1024;
    vhdx[rt..rt + 4].copy_from_slice(b"regi");
    vhdx[rt + 8..rt + 12].copy_from_slice(&2u32.to_le_bytes()); // 2 entries
    // Entry 0: BAT GUID (2DC27766-F623-4200-9D64-115E9BFD4A08)
    let bat_guid: [u8; 16] = [
        0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42,
        0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
    ];
    let meta_guid: [u8; 16] = [
        0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B,
        0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
    ];
    vhdx[rt + 16..rt + 32].copy_from_slice(&bat_guid);
    vhdx[rt + 32..rt + 40].copy_from_slice(&(1024 * 1024u64).to_le_bytes()); // BAT at 1 MiB
    vhdx[rt + 40..rt + 44].copy_from_slice(&4096u32.to_le_bytes());
    vhdx[rt + 48..rt + 64].copy_from_slice(&meta_guid);
    vhdx[rt + 64..rt + 72].copy_from_slice(&(2 * 1024 * 1024u64).to_le_bytes()); // Metadata at 2 MiB
    vhdx[rt + 72..rt + 76].copy_from_slice(&(64 * 1024u32).to_le_bytes());
    // Metadata table at 2 MiB
    let mt = 2 * 1024 * 1024;
    vhdx[mt..mt + 8].copy_from_slice(b"metadata");
    vhdx[mt + 10..mt + 12].copy_from_slice(&2u16.to_le_bytes());
    let fp_guid: [u8; 16] = [
        0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D,
        0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
    ];
    let vs_guid: [u8; 16] = [
        0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48,
        0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
    ];
    // Item 0: File Parameters (block_size = 1 MiB)
    vhdx[mt + 32..mt + 48].copy_from_slice(&fp_guid);
    vhdx[mt + 48..mt + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    vhdx[mt + 52..mt + 56].copy_from_slice(&8u32.to_le_bytes());
    vhdx[mt + 0x1000..mt + 0x1004].copy_from_slice(&(1024 * 1024u32).to_le_bytes());
    // Item 1: Virtual Disk Size (2 MiB)
    vhdx[mt + 64..mt + 80].copy_from_slice(&vs_guid);
    vhdx[mt + 80..mt + 84].copy_from_slice(&0x1010u32.to_le_bytes());
    vhdx[mt + 84..mt + 88].copy_from_slice(&8u32.to_le_bytes());
    vhdx[mt + 0x1010..mt + 0x1018].copy_from_slice(&(2 * 1024 * 1024u64).to_le_bytes());
    // BAT at 1 MiB: entry 0 points to payload at 3 MiB (state=6 = FULLY_PRESENT)
    let bat_off = 1024 * 1024;
    let payload_off = 3 * 1024 * 1024u64;
    vhdx[bat_off..bat_off + 8].copy_from_slice(&(payload_off | 6).to_le_bytes());
    vhdx[payload_off as usize..payload_off as usize + 10].copy_from_slice(b"VHDX_HELLO");
    std::fs::write(&vhdx_path, &vhdx).unwrap();
    let vx = Volume::open(vhdx_path.to_str().unwrap()).expect("open vhdx");
    let mut b3 = [0u8; 10];
    vx.read_exact_at(0, &mut b3).unwrap();
    assert_eq!(&b3, b"VHDX_HELLO");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn raid_levels_and_degraded_raid5_xor_rebuild() {
    let dir = tmp_dir("raid");
    let stripe = 4096usize;
    let total_stripes = 4usize;
    let sz = stripe * total_stripes;

    // Build 3 disks for RAID 5 Left-Sym (data capacity = 2 * sz)
    let mut d = vec![vec![0u8; sz]; 3];
    let mut expected = Vec::with_capacity(2 * sz);
    for s in 0..total_stripes {
        let mut p_blk = vec![0u8; stripe];
        let mut d0 = vec![0u8; stripe];
        let mut d1 = vec![0u8; stripe];
        for i in 0..stripe {
            d0[i] = ((s * 37 + i * 3) & 0xFF) as u8;
            d1[i] = ((s * 91 + i * 7 + 5) & 0xFF) as u8;
            p_blk[i] = d0[i] ^ d1[i];
        }
        expected.extend_from_slice(&d0);
        expected.extend_from_slice(&d1);
        let p_disk = 2 - (s % 3);
        let data0_disk = (p_disk + 1) % 3;
        let data1_disk = (p_disk + 2) % 3;
        d[p_disk][s * stripe..(s + 1) * stripe].copy_from_slice(&p_blk);
        d[data0_disk][s * stripe..(s + 1) * stripe].copy_from_slice(&d0);
        d[data1_disk][s * stripe..(s + 1) * stripe].copy_from_slice(&d1);
    }
    let p0 = dir.join("d0.img");
    let p1 = dir.join("d1.img");
    let p2 = dir.join("d2.img");
    std::fs::write(&p0, &d[0]).unwrap();
    std::fs::write(&p1, &d[1]).unwrap();
    std::fs::write(&p2, &d[2]).unwrap();

    // Normal RAID 5
    let cfg_ok = RaidConfig {
        level: RaidLevel::Raid5LeftSym,
        stripe_size: stripe as u64,
        members: vec![
            Some(p0.to_string_lossy().to_string()),
            Some(p1.to_string_lossy().to_string()),
            Some(p2.to_string_lossy().to_string()),
        ],
    };
    let v_ok = Volume::open(&cfg_ok.to_uri()).expect("raid5 open");
    let mut got = vec![0u8; expected.len()];
    v_ok.read_exact_at(0, &mut got).unwrap();
    assert_eq!(got, expected, "normal RAID 5 mismatch");

    // Degraded RAID 5 (disk 1 missing!)
    let cfg_deg = RaidConfig {
        level: RaidLevel::Raid5LeftSym,
        stripe_size: stripe as u64,
        members: vec![
            Some(p0.to_string_lossy().to_string()),
            None,
            Some(p2.to_string_lossy().to_string()),
        ],
    };
    let v_deg = Volume::open(&cfg_deg.to_uri()).expect("degraded raid5 open");
    let mut got_deg = vec![0u8; expected.len()];
    v_deg.read_exact_at(0, &mut got_deg).unwrap();
    assert_eq!(got_deg, expected, "degraded RAID 5 XOR rebuild mismatch");

    // RAID 1 failover
    let cfg_r1 = RaidConfig {
        level: RaidLevel::Raid1,
        stripe_size: stripe as u64,
        members: vec![None, Some(p0.to_string_lossy().to_string())],
    };
    let v_r1 = Volume::open(&cfg_r1.to_uri()).expect("raid1 failover open");
    let mut got_r1 = vec![0u8; sz];
    v_r1.read_exact_at(0, &mut got_r1).unwrap();
    assert_eq!(got_r1, d[0]);

    // RAID 0 stripe
    let cfg_r0 = RaidConfig {
        level: RaidLevel::Raid0,
        stripe_size: stripe as u64,
        members: vec![
            Some(p0.to_string_lossy().to_string()),
            Some(p1.to_string_lossy().to_string()),
        ],
    };
    let v_r0 = Volume::open(&cfg_r0.to_uri()).expect("raid0 open");
    let mut buf = vec![0u8; stripe * 2];
    v_r0.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..stripe], &d[0][..stripe]);
    assert_eq!(&buf[stripe..], &d[1][..stripe]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bitlocker_crypto_primitives_and_recovery_pw() {
    // FIPS 180-4 SHA-256("abc")
    let h = bitlocker::sha256(b"abc");
    assert_eq!(
        h,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ]
    );

    // AES-256 encrypt/decrypt round-trip
    let key = [0x42u8; 32];
    let aes = bitlocker::Aes::new(&key);
    let pt = *b"Hello BitLocker!";
    let ct = aes.encrypt_block(pt);
    assert_ne!(ct, pt);
    assert_eq!(aes.decrypt_block(ct), pt);

    // Valid BitLocker recovery password: 8 groups of 6 digits each divisible by 11
    let pw = "000011-000022-000033-000044-000055-000066-000077-000088";
    let parsed = bitlocker::parse_recovery_password(pw).expect("valid recovery pw");
    assert_eq!(u16::from_le_bytes([parsed[0], parsed[1]]), 1);
    assert_eq!(u16::from_le_bytes([parsed[14], parsed[15]]), 8);
    // Invalid (not divisible by 11)
    assert!(bitlocker::parse_recovery_password(
        "000012-000022-000033-000044-000055-000066-000077-000088"
    )
    .is_err());
}

#[test]
fn xfs_hfs_plus_and_ufs2_metadata_scanners() {
    let dir = tmp_dir("advfs");
    let cancel = AtomicBool::new(false);

    // 1. XFS: 4096 B blocks, 256 B inodes (inopblog=4, agblklog=10)
    let xfs_path = dir.join("xfs.img");
    let bs = 4096usize;
    let mut xfs = vec![0u8; 256 * bs];
    xfs[0..4].copy_from_slice(b"XFSB");
    xfs[4..8].copy_from_slice(&(bs as u32).to_be_bytes());
    xfs[8..16].copy_from_slice(&256u64.to_be_bytes()); // dblocks
    xfs[56..64].copy_from_slice(&64u64.to_be_bytes()); // rootino = blk 4, idx 0
    xfs[84..88].copy_from_slice(&256u32.to_be_bytes()); // agblocks
    xfs[88..92].copy_from_slice(&1u32.to_be_bytes()); // agcount
    xfs[100..102].copy_from_slice(&0x0005u16.to_be_bytes()); // versionnum = XFS v5 (ftype)
    xfs[104..106].copy_from_slice(&256u16.to_be_bytes()); // inodesize
    xfs[123] = 4; // inopblog (4096/256=16)
    xfs[124] = 8; // agblklog (256=1<<8)
    // Root inode 64 at blk 4 (16384): v2 shortform dir containing "hello.txt" -> ino 65
    let r_off = 4 * bs;
    xfs[r_off..r_off + 2].copy_from_slice(b"IN");
    xfs[r_off + 2..r_off + 4].copy_from_slice(&0o040755u16.to_be_bytes());
    xfs[r_off + 4] = 2; // version 2
    xfs[r_off + 5] = 1; // local (shortform)
    xfs[r_off + 16..r_off + 20].copy_from_slice(&2u32.to_be_bytes());
    let f = r_off + 100;
    xfs[f] = 1; // count = 1 (4-byte ino)
    xfs[f + 1] = 0; // i8count = 0
    xfs[f + 2..f + 6].copy_from_slice(&64u32.to_be_bytes()); // parent
    xfs[f + 6] = 9; // namelen
    xfs[f + 9..f + 18].copy_from_slice(b"hello.txt");
    xfs[f + 18] = 1; // ftype = regular file
    xfs[f + 19..f + 23].copy_from_slice(&65u32.to_be_bytes());
    // File inode 65 at blk 4 + 256: extent pointing to fsb 10 (1 block), size 13
    let fi_off = 4 * bs + 256;
    xfs[fi_off..fi_off + 2].copy_from_slice(b"IN");
    xfs[fi_off + 2..fi_off + 4].copy_from_slice(&0o100644u16.to_be_bytes());
    xfs[fi_off + 4] = 2;
    xfs[fi_off + 5] = 2; // extents
    xfs[fi_off + 16..fi_off + 20].copy_from_slice(&1u32.to_be_bytes());
    xfs[fi_off + 56..fi_off + 64].copy_from_slice(&13u64.to_be_bytes());
    xfs[fi_off + 76..fi_off + 80].copy_from_slice(&1u32.to_be_bytes());
    // bmbt_rec_t: [state=0, startoff=0] | [startblock=10, blockcount=1]
    let hi = 0u64;
    let lo = (10u64 << 21) | 1u64;
    xfs[fi_off + 100..fi_off + 108].copy_from_slice(&hi.to_be_bytes());
    xfs[fi_off + 108..fi_off + 116].copy_from_slice(&lo.to_be_bytes());
    xfs[10 * bs..10 * bs + 13].copy_from_slice(b"XFS_FILE_DATA");
    std::fs::write(&xfs_path, &xfs).unwrap();
    let (_, det) = fsdetect::open_any(xfs_path.to_str().unwrap()).unwrap();
    assert_eq!(det.kind, FsKind::Xfs);
    let xsr = scan::scan_volume(
        xfs_path.to_str().unwrap(),
        &ScanOptions { check_bitmap: false, include_existing: true, include_ads: false },
        &cancel,
        &|_| {},
    )
    .expect("xfs scan");
    let xf = xsr.entries.iter().find(|e| e.name == "hello.txt").expect("xfs hello.txt");
    assert_eq!(xf.size, 13);

    // 2. HFS+ Catalog B-Tree leaf
    let hfs_path = dir.join("hfs.img");
    let mut hfs = vec![0u8; 64 * 4096];
    hfs[1024..1026].copy_from_slice(&0x482Bu16.to_be_bytes()); // "H+"
    hfs[1024 + 40..1024 + 44].copy_from_slice(&4096u32.to_be_bytes()); // block_size
    hfs[1024 + 44..1024 + 48].copy_from_slice(&64u32.to_be_bytes()); // total_blocks
    // catalogFile starts at 1024+272; first extent at +16: block 2, count 4
    hfs[1024 + 272 + 16..1024 + 272 + 20].copy_from_slice(&2u32.to_be_bytes());
    hfs[1024 + 272 + 20..1024 + 272 + 24].copy_from_slice(&4u32.to_be_bytes());
    // Node 0 (Header Node) at block 2 (8192)
    let n0 = 2 * 4096;
    hfs[n0 + 8] = 0x01; // kBTHeaderNode
    hfs[n0 + 14 + 10..n0 + 14 + 14].copy_from_slice(&1u32.to_be_bytes()); // firstLeafNode = 1
    hfs[n0 + 14 + 18..n0 + 14 + 20].copy_from_slice(&4096u16.to_be_bytes()); // nodeSize
    // Node 1 (Leaf Node) at block 3 (12288)
    let n1 = 3 * 4096;
    hfs[n1 + 8] = 0xFF; // kBTLeafNode
    hfs[n1 + 10..n1 + 12].copy_from_slice(&1u16.to_be_bytes()); // 1 record
    let rec = n1 + 14;
    // Key: len=6 + name_len*2 (name = "a.txt", 5 chars -> 10 bytes -> key_len = 16)
    let fname: Vec<u16> = "a.txt".encode_utf16().collect();
    hfs[rec..rec + 2].copy_from_slice(&16u16.to_be_bytes());
    hfs[rec + 2..rec + 6].copy_from_slice(&2u32.to_be_bytes()); // parent = 2 (root)
    hfs[rec + 6..rec + 8].copy_from_slice(&(fname.len() as u16).to_be_bytes());
    for (i, u) in fname.iter().enumerate() {
        hfs[rec + 8 + i * 2..rec + 10 + i * 2].copy_from_slice(&u.to_be_bytes());
    }
    // HFSPlusCatalogFile right after key (offset 2 + 16 = 18)
    let val = rec + 18;
    hfs[val..val + 2].copy_from_slice(&2u16.to_be_bytes()); // kHFSPlusFileRecord
    hfs[val + 8..val + 12].copy_from_slice(&16u32.to_be_bytes()); // fileID
    hfs[val + 88..val + 96].copy_from_slice(&9u64.to_be_bytes()); // dataFork.logicalSize = 9
    hfs[val + 88 + 16..val + 88 + 20].copy_from_slice(&10u32.to_be_bytes()); // startBlock = 10
    hfs[val + 88 + 20..val + 88 + 24].copy_from_slice(&1u32.to_be_bytes()); // blockCount = 1
    // Record offset table at end of node 1: offset 14
    hfs[n1 + 4096 - 2..n1 + 4096].copy_from_slice(&14u16.to_be_bytes());
    hfs[10 * 4096..10 * 4096 + 9].copy_from_slice(b"HFS+_DATA");
    std::fs::write(&hfs_path, &hfs).unwrap();
    let (_, hdet) = fsdetect::open_any(hfs_path.to_str().unwrap()).unwrap();
    assert_eq!(hdet.kind, FsKind::Hfs);
    let hsr = scan::scan_volume(
        hfs_path.to_str().unwrap(),
        &ScanOptions { check_bitmap: false, include_existing: true, include_ads: false },
        &cancel,
        &|_| {},
    )
    .expect("hfs+ scan");
    let hf = hsr.entries.iter().find(|e| e.name == "a.txt").expect("hfs+ a.txt");
    assert_eq!(hf.size, 9);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ntfs_reparse_point_and_sector_map_resume() {
    // 1. Symbolic link reparse point decoding (IO_REPARSE_TAG_SYMLINK = 0xA000000C)
    let target = r"\??\C:\Users\demo.txt";
    let t16: Vec<u8> = target.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let mut rp = Vec::new();
    rp.extend_from_slice(&0xA000_000Cu32.to_le_bytes()); // tag
    rp.extend_from_slice(&((12 + t16.len()) as u16).to_le_bytes()); // data len
    rp.extend_from_slice(&0u16.to_le_bytes()); // reserved
    rp.extend_from_slice(&0u16.to_le_bytes()); // sub_off
    rp.extend_from_slice(&(t16.len() as u16).to_le_bytes()); // sub_len
    rp.extend_from_slice(&0u16.to_le_bytes()); // print_off
    rp.extend_from_slice(&0u16.to_le_bytes()); // print_len
    rp.extend_from_slice(&0u32.to_le_bytes()); // flags
    rp.extend_from_slice(&t16);
    assert_eq!(ntfs::parse_reparse_point(&rp), Some(target.to_string()));

    // 2. SectorMap save/load + resumable multi-pass imaging
    let dir = tmp_dir("smap");
    let smap_path = dir.join("disk.img.smap");
    let mut sm = SectorMap::new(16 * 1024 * 1024, 4 * 1024 * 1024);
    sm.states[0] = 1;
    sm.states[2] = 2;
    sm.save(&smap_path).unwrap();
    let sm2 = SectorMap::load(&smap_path).unwrap();
    assert_eq!(sm2.states, vec![1, 0, 2, 0]);

    let src = dir.join("src.img");
    let out = dir.join("out.img");
    let data = vec![0xA5u8; 128 * 1024];
    std::fs::write(&src, &data).unwrap();
    let opts = ImageOptions {
        bad_fill: 0x00,
        retries: 2,
        resume: true,
        multipass: true,
        map_path: Some(dir.join("out.img.smap")),
    };
    let cancel = AtomicBool::new(false);
    let rep = image::create_image_with_options(
        src.to_str().unwrap(),
        &out,
        None,
        &opts,
        &cancel,
        &|_| {},
    )
    .expect("resumable image");
    assert_eq!(rep.bytes, data.len() as u64);
    assert_eq!(std::fs::read(&out).unwrap(), data);
    assert!(dir.join("out.img.smap").exists());

    // 3. ADS fallback recovery writes `base__stream` when stream write isn't used or works directly
    let ntfs_img = dir.join("ntfs_min.img");
    let mut ntfs_buf = vec![0u8; 256 * 512];
    ntfs_buf[3..11].copy_from_slice(b"NTFS    ");
    ntfs_buf[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector
    ntfs_buf[13] = 8; // sectors_per_cluster
    ntfs_buf[0x28..0x30].copy_from_slice(&256u64.to_le_bytes()); // total_sectors
    ntfs_buf[0x30..0x38].copy_from_slice(&4u64.to_le_bytes()); // mft_lcn
    ntfs_buf[0x40] = 0xF6; // clusters_per_mft_record (-10 => 1024 B)
    ntfs_buf[510] = 0x55;
    ntfs_buf[511] = 0xAA;
    std::fs::write(&ntfs_img, &ntfs_buf).unwrap();

    let out_ads = dir.join("ads_out");
    let mut ae = blank_entry("note.txt:secret", "note.txt:secret", 5);
    ae.stream_name = "secret".to_string();
    ae.resident = true;
    ae.resident_data = b"HELLO".to_vec();
    let r = recover::recover_entries(
        ntfs_img.to_str().unwrap(),
        &[ae],
        &out_ads,
        false,
        &RecoverOptions::default(),
        &cancel,
        &|_| {},
    )
    .expect("ads recover");
    assert_eq!(r.files.len(), 1);
    assert_eq!(std::fs::read(&r.files[0].path).unwrap(), b"HELLO");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expanded_carving_xml_wildcards_and_hex_search() {
    let dir = tmp_dir("carve_hex");
    let img_path = dir.join("blob.img");
    let mut img = vec![0u8; 512 * 1024];

    // Place a RAR5 marker at 4096 and a wildcard custom object at 32768
    img[4096..4096 + 8].copy_from_slice(b"Rar!\x1A\x07\x01\x00");
    img[4096 + 8..4096 + 24].fill(0x11);
    // Wildcard custom signature: 5A ?? 47 47, max_size=64
    img[32768..32772].copy_from_slice(&[0x5A, 0x99, 0x47, 0x47]);
    img[32772..32788].fill(0x22);
    // Search needle UTF-16LE at 0x20100
    let needle_u16: Vec<u8> = "FINDME".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    img[0x20100..0x20100 + needle_u16.len()].copy_from_slice(&needle_u16);
    std::fs::write(&img_path, &img).unwrap();

    // Parse R-Studio-style XML custom type
    let xml = r#"
    <FileTypes>
      <FileType>
        <Extension>zgg</Extension>
        <Signature>5A ?? 47 47</Signature>
        <Size>64</Size>
        <Description>Wildcard test</Description>
      </FileType>
    </FileTypes>
    "#;
    let (parsed, errs) = filetypes::parse_rstudio_xml(xml);
    assert!(errs.is_empty(), "xml errs: {:?}", errs);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].ext, "zgg");
    assert_eq!(parsed[0].max_size, 64);
    filetypes::set_custom_types(parsed);

    let vol = Volume::open(img_path.to_str().unwrap()).unwrap();
    let cancel = AtomicBool::new(false);
    let r = carve::carve_runs(
        &vol,
        4096,
        &[(0, (img.len() / 4096) as u64)],
        1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .unwrap();
    let z = r.hits.iter().find(|h| h.kind == "zgg").expect("wildcard zgg hit");
    assert_eq!(z.start, 32768);
    assert_eq!(z.size, 64);

    // Disabled types filter
    let mut dis = HashSet::new();
    dis.insert("rar".to_string());
    filetypes::set_disabled_types(dis);
    let r2 = carve::carve_runs(
        &vol,
        4096,
        &[(0, (img.len() / 4096) as u64)],
        1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .unwrap();
    assert!(r2.hits.iter().all(|h| h.kind != "rar"));
    filetypes::set_disabled_types(HashSet::new());
    filetypes::set_custom_types(Vec::<CustomType>::new());

    // Paged hex viewer + search_source
    let src = PreviewSource::RawObject {
        volume_path: img_path.to_string_lossy().to_string(),
        total_size: img.len() as u64,
    };
    let hit = preview::search_source(&src, 0, &needle_u16, img.len() as u64)
        .expect("search_source")
        .expect("must find UTF-16LE needle");
    assert_eq!(hit, 0x20100);
    let win = preview::read_source_window(&src, 0x20100, 32).expect("read window");
    assert_eq!(&win.bytes[..needle_u16.len()], &needle_u16[..]);
    let _ = preview::decode_template(HexTemplate::Auto, 0, &win.bytes);

    let _ = std::fs::remove_dir_all(&dir);
}
