//! End-to-end test over a synthetic NTFS volume image (no admin rights needed).
//! It builds a 2 MiB image with a boot sector, $MFT, $Bitmap, deleted files
//! (non-resident / resident / erased data / reused cluster), a PNG and a ZIP
//! in free clusters, then runs scan -> recover -> carve -> carve recover.

use std::sync::atomic::AtomicBool;

use burrowrecover::carve;
use burrowrecover::recover;
use burrowrecover::salvage::{self, SalvageOptions};
use burrowrecover::scan::{self, MftEntry, ScanOptions};

const SECTOR: usize = 512;
const CLUSTER: usize = 4096;
const REC: usize = 1024;
const TOTAL_SECTORS: u64 = 4096; // 2 MiB
const MFT_LCN: u64 = 4;
const MFT_CLUSTERS: u64 = 8;
const BITMAP_LCN: u64 = 20;

fn enc_unsigned(v: u64) -> Vec<u8> {
    let mut n = 1usize;
    while n < 8 && (v >> (8 * n)) != 0 {
        n += 1;
    }
    v.to_le_bytes()[..n].to_vec()
}

fn enc_signed(d: i64) -> Vec<u8> {
    let mut n = 1usize;
    while n < 8 {
        let bits = 8 * n;
        let min = -(1i64 << (bits - 1));
        let max = (1i64 << (bits - 1)) - 1;
        if d >= min && d <= max {
            return d.to_le_bytes()[..n].to_vec();
        }
        n += 1;
    }
    d.to_le_bytes().to_vec()
}

fn encode_runlist(runs: &[(Option<u64>, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev: i64 = 0;
    for (lcn, count) in runs {
        let cb = enc_unsigned(*count);
        match lcn {
            None => {
                out.push(cb.len() as u8);
                out.extend_from_slice(&cb);
            }
            Some(l) => {
                let delta = *l as i64 - prev;
                prev = *l as i64;
                let db = enc_signed(delta);
                out.push(((db.len() as u8) << 4) | (cb.len() as u8));
                out.extend_from_slice(&cb);
                out.extend_from_slice(&db);
            }
        }
    }
    out.push(0);
    out
}

fn attr_resident(attr_type: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_off = 24usize;
    let value_off = (name_off + units.len() * 2 + 7) & !7;
    let mut len = value_off + value.len();
    len = (len + 7) & !7;
    let mut a = vec![0u8; len];
    a[0..4].copy_from_slice(&attr_type.to_le_bytes());
    a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    a[8] = 0;
    a[9] = units.len() as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[20..22].copy_from_slice(&(value_off as u16).to_le_bytes());
    for (i, u) in units.iter().enumerate() {
        a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    a[value_off..value_off + value.len()].copy_from_slice(value);
    a
}

fn attr_nonresident(
    attr_type: u32,
    name: &str,
    runs: &[(Option<u64>, u64)],
    real_size: u64,
    allocated: u64,
) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_off = 64usize;
    let run_off = (name_off + units.len() * 2 + 7) & !7;
    let rl = encode_runlist(runs);
    let mut len = run_off + rl.len();
    len = (len + 7) & !7;
    let mut a = vec![0u8; len];
    a[0..4].copy_from_slice(&attr_type.to_le_bytes());
    a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    a[8] = 1;
    a[9] = units.len() as u8;
    a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
    a[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
    a[40..48].copy_from_slice(&allocated.to_le_bytes());
    a[48..56].copy_from_slice(&real_size.to_le_bytes());
    a[56..64].copy_from_slice(&real_size.to_le_bytes());
    for (i, u) in units.iter().enumerate() {
        a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    a[run_off..run_off + rl.len()].copy_from_slice(&rl);
    a
}

fn attr_nonresident_vcn(
    attr_type: u32,
    name: &str,
    runs: &[(Option<u64>, u64)],
    real_size: u64,
    allocated: u64,
    start_vcn: u64,
) -> Vec<u8> {
    let mut a = attr_nonresident(attr_type, name, runs, real_size, allocated);
    a[16..24].copy_from_slice(&start_vcn.to_le_bytes());
    a
}

fn file_name_value(
    parent: u64,
    parent_seq: u16,
    name: &str,
    ns: u8,
    real_size: u64,
    allocated: u64,
    flags: u32,
    times: [u64; 4],
) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut v = vec![0u8; 0x42 + units.len() * 2];
    let pref: u64 = (parent & 0x0000_FFFF_FFFF_FFFF) | ((parent_seq as u64) << 48);
    v[0..8].copy_from_slice(&pref.to_le_bytes());
    for i in 0..4 {
        v[8 + i * 8..16 + i * 8].copy_from_slice(&times[i].to_le_bytes());
    }
    v[0x28..0x30].copy_from_slice(&allocated.to_le_bytes());
    v[0x30..0x38].copy_from_slice(&real_size.to_le_bytes());
    v[0x38..0x3C].copy_from_slice(&flags.to_le_bytes());
    v[0x40] = units.len() as u8;
    v[0x41] = ns;
    for (i, u) in units.iter().enumerate() {
        v[0x42 + i * 2..0x42 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    v
}

fn build_mft_record(record_no: u32, seq: u16, flags: u16, attrs: Vec<Vec<u8>>) -> Vec<u8> {
    let mut rec = vec![0u8; REC];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_ofs
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usa_count (2 sectors + 1)
    rec[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
    rec[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
    rec[0x14..0x16].copy_from_slice(&56u16.to_le_bytes()); // first attr offset
    rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    rec[0x1C..0x20].copy_from_slice(&(REC as u32).to_le_bytes());
    rec[0x28..0x2A].copy_from_slice(&1u16.to_le_bytes());
    rec[0x2C..0x30].copy_from_slice(&record_no.to_le_bytes());
    let mut pos = 56usize;
    for a in attrs {
        assert!(pos + a.len() <= 500, "record {} attrs overflow", record_no);
        rec[pos..pos + a.len()].copy_from_slice(&a);
        pos += a.len();
    }
    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    pos += 4;
    let used = (pos + 7) & !7;
    rec[0x18..0x1C].copy_from_slice(&(used as u32).to_le_bytes());
    // Apply the update sequence array.
    let usn = [0x11u8, 0x22u8];
    let t0 = [rec[510], rec[511]];
    let t1 = [rec[1022], rec[1023]];
    rec[48..50].copy_from_slice(&usn);
    rec[50..52].copy_from_slice(&t0);
    rec[52..54].copy_from_slice(&t1);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
    rec
}

fn fn_attr(
    parent: u64,
    parent_seq: u16,
    name: &str,
    ns: u8,
    real_size: u64,
    allocated: u64,
    flags: u32,
) -> Vec<u8> {
    let times = [133_000_000_000_000_000u64; 4];
    attr_resident(
        0x30,
        "",
        &file_name_value(parent, parent_seq, name, ns, real_size, allocated, flags, times),
    )
}

fn build_boot() -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[3..11].copy_from_slice(b"NTFS    ");
    b[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    b[13] = (CLUSTER / SECTOR) as u8;
    b[0x28..0x30].copy_from_slice(&TOTAL_SECTORS.to_le_bytes());
    b[0x30..0x38].copy_from_slice(&MFT_LCN.to_le_bytes());
    b[0x40] = (-10i8) as u8; // 2^10 = 1024 bytes
    b[0x44] = 1; // one cluster
    b[0x48..0x50].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());
    b
}

fn write_image(path: &std::path::Path) -> Vec<u8> {
    let mut img = vec![0u8; (TOTAL_SECTORS as usize) * SECTOR];
    let boot = build_boot();
    img[..512].copy_from_slice(&boot[..512]);

    let mft_base = MFT_LCN as usize * CLUSTER;
    let put_rec = |img: &mut Vec<u8>, no: usize, rec: &[u8]| {
        let off = mft_base + no * REC;
        img[off..off + REC].copy_from_slice(rec);
    };

    // 0: $MFT
    put_rec(
        &mut img,
        0,
        &build_mft_record(
            0,
            1,
            0x01,
            vec![
                fn_attr(5, 1, "$MFT", 3, 32768, 32768, 0),
                attr_nonresident(
                    0x80,
                    "",
                    &[(Some(MFT_LCN), MFT_CLUSTERS)],
                    32768,
                    32768,
                ),
            ],
        ),
    );
    // 5: root directory
    put_rec(
        &mut img,
        5,
        &build_mft_record(5, 1, 0x03, vec![fn_attr(5, 1, ".", 3, 0, 0, 0x1000_0000)]),
    );
    // 6: $Bitmap
    put_rec(
        &mut img,
        6,
        &build_mft_record(
            6,
            1,
            0x01,
            vec![
                fn_attr(5, 1, "$Bitmap", 3, 64, 4096, 0),
                attr_nonresident(0x80, "", &[(Some(BITMAP_LCN), 1)], 64, 4096),
            ],
        ),
    );
    // 16: active directory "docs"
    put_rec(
        &mut img,
        16,
        &build_mft_record(
            16,
            5,
            0x03,
            vec![fn_attr(5, 1, "docs", 3, 0, 0, 0x1000_0000)],
        ),
    );
    // 17: deleted file "deleted.txt" (non-resident, 2 clusters at LCN 100)
    put_rec(
        &mut img,
        17,
        &build_mft_record(
            17,
            7,
            0x00,
            vec![
                fn_attr(16, 5, "deleted.txt", 3, 5000, 8192, 0x20),
                attr_nonresident(0x80, "", &[(Some(100), 2)], 5000, 8192),
            ],
        ),
    );
    // 18: deleted small resident file "note.txt"
    put_rec(
        &mut img,
        18,
        &build_mft_record(
            18,
            8,
            0x00,
            vec![
                fn_attr(16, 5, "note.txt", 1, 11, 11, 0x20),
                attr_resident(0x80, "", b"hello world"),
            ],
        ),
    );
    // 19: active file "alive.bin" (must not be listed)
    put_rec(
        &mut img,
        19,
        &build_mft_record(
            19,
            9,
            0x01,
            vec![
                fn_attr(16, 5, "alive.bin", 3, 100, 4096, 0x20),
                attr_nonresident(0x80, "", &[(Some(150), 1)], 100, 4096),
            ],
        ),
    );
    // 20: deleted directory "olddir"
    put_rec(
        &mut img,
        20,
        &build_mft_record(
            20,
            3,
            0x02,
            vec![fn_attr(5, 1, "olddir", 3, 0, 0, 0x1000_0000)],
        ),
    );
    // 21: deleted file inside deleted directory; its data cluster is all 0x00 (erased)
    put_rec(
        &mut img,
        21,
        &build_mft_record(
            21,
            4,
            0x00,
            vec![
                fn_attr(20, 3, "child.dat", 3, 4096, 4096, 0x20),
                attr_nonresident(0x80, "", &[(Some(102), 1)], 4096, 4096),
            ],
        ),
    );
    // 22: deleted file whose cluster is marked used again in $Bitmap
    put_rec(
        &mut img,
        22,
        &build_mft_record(
            22,
            6,
            0x00,
            vec![
                fn_attr(16, 5, "reused.bin", 3, 4096, 4096, 0x20),
                attr_nonresident(0x80, "", &[(Some(30), 1)], 4096, 4096),
            ],
        ),
    );

    // 23: deleted file whose $DATA runlist is split across an extension record (24).
    let split_seq = 10u16;
    put_rec(
        &mut img,
        23,
        &build_mft_record(
            23,
            split_seq,
            0x00,
            vec![
                fn_attr(16, 5, "split.bin", 3, 8192, 8192, 0x20),
                attr_nonresident_vcn(0x80, "", &[(Some(110), 1)], 8192, 8192, 0),
            ],
        ),
    );
    let mut ext = build_mft_record(
        24,
        split_seq,
        0x00,
        vec![attr_nonresident_vcn(
            0x80,
            "",
            &[(Some(111), 1)],
            8192,
            8192,
            1,
        )],
    );
    let base_ref: u64 = 23u64 | ((split_seq as u64) << 48);
    ext[0x20..0x28].copy_from_slice(&base_ref.to_le_bytes());
    put_rec(&mut img, 24, &ext);

    // $Bitmap: clusters 0..=20 used, cluster 30 used, everything else free.
    let bm_off = BITMAP_LCN as usize * CLUSTER;
    img[bm_off] = 0xFF;
    img[bm_off + 1] = 0xFF;
    img[bm_off + 2] = 0x1F;
    img[bm_off + 3] = 0x40; // cluster 30

    // Deleted file data: bytes 1..=251 repeating.
    let pattern: Vec<u8> = (0..8192).map(|i| (i % 251) as u8 + 1).collect();
    img[100 * CLUSTER..100 * CLUSTER + 8192].copy_from_slice(&pattern);

    // Cluster 102 stays all 0x00 (erased data).
    // Cluster 30: some data (reused).
    img[30 * CLUSTER..30 * CLUSTER + 4096].fill(0x5A);
    // A PNG inside the in-use cluster 30 (must be reported as in-use by the raw pass).
    let used_png_off = 30 * CLUSTER + 100;
    let mut used_png: Vec<u8> = Vec::new();
    used_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    used_png.extend_from_slice(&13u32.to_be_bytes());
    used_png.extend_from_slice(b"IHDR");
    used_png.extend_from_slice(&[0u8; 13]);
    used_png.extend_from_slice(&[0u8; 4]);
    used_png.extend_from_slice(&4u32.to_be_bytes());
    used_png.extend_from_slice(b"IDAT");
    used_png.extend_from_slice(&[1, 2, 3, 4]);
    used_png.extend_from_slice(&[0u8; 4]);
    used_png.extend_from_slice(&0u32.to_be_bytes());
    used_png.extend_from_slice(b"IEND");
    used_png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    assert_eq!(used_png.len(), 61);
    img[used_png_off..used_png_off + used_png.len()].copy_from_slice(&used_png);
    // Cluster 150 (alive.bin).
    img[150 * CLUSTER..150 * CLUSTER + 4096].fill(0x33);
    // Clusters 110/111 (split.bin fragments).
    for i in 0..4096usize {
        img[110 * CLUSTER + i] = (i % 200) as u8 + 1;
        img[111 * CLUSTER + i] = (i % 150) as u8 + 101;
    }

    // Fake PNG at cluster 200 (total 61 bytes).
    let png_off = 200 * CLUSTER;
    let mut png: Vec<u8> = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0u8; 13]);
    png.extend_from_slice(&[0u8; 4]); // CRC placeholder
    png.extend_from_slice(&4u32.to_be_bytes());
    png.extend_from_slice(b"IDAT");
    png.extend_from_slice(&[1, 2, 3, 4]);
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    assert_eq!(png.len(), 61);
    img[png_off..png_off + png.len()].copy_from_slice(&png);

    // Fake ZIP at cluster 210 (total 62 bytes: 30 LFH + "a.txt" + "hello" + 22 EOCD).
    let zip_off = 210 * CLUSTER;
    let mut zip: Vec<u8> = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes()); // version
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&0u16.to_le_bytes()); // method: store
    zip.extend_from_slice(&0u16.to_le_bytes()); // time
    zip.extend_from_slice(&0u16.to_le_bytes()); // date
    zip.extend_from_slice(&0u32.to_le_bytes()); // crc
    zip.extend_from_slice(&5u32.to_le_bytes()); // comp size
    zip.extend_from_slice(&5u32.to_le_bytes()); // uncomp size
    zip.extend_from_slice(&5u16.to_le_bytes()); // fn len
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(b"a.txt");
    zip.extend_from_slice(b"hello");
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&[0u8; 18]);
    assert_eq!(zip.len(), 62);
    img[zip_off..zip_off + zip.len()].copy_from_slice(&zip);

    // Known File Types test blobs (free clusters 220..225)
    let sevenz_off = 220 * CLUSTER;
    let mut sevenz = vec![0u8; 32];
    sevenz[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    sevenz[7] = 4;
    img[sevenz_off..sevenz_off + 32].copy_from_slice(&sevenz);

    let bmp_off = 221 * CLUSTER;
    let mut bmp = vec![0u8; 54];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&54u32.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    img[bmp_off..bmp_off + 54].copy_from_slice(&bmp);

    let gif_off = 222 * CLUSTER;
    let mut gif: Vec<u8> = Vec::new();
    gif.extend_from_slice(b"GIF89a");
    gif.extend_from_slice(&1u16.to_le_bytes());
    gif.extend_from_slice(&1u16.to_le_bytes());
    gif.push(0x00);
    gif.push(0);
    gif.push(0);
    gif.push(0x2C);
    gif.extend_from_slice(&[0u8; 8]);
    gif.push(0x00);
    gif.push(0x02);
    gif.push(0x01);
    gif.push(0x00);
    gif.push(0x00);
    gif.push(0x3B);
    assert_eq!(gif.len(), 28);
    img[gif_off..gif_off + gif.len()].copy_from_slice(&gif);

    let wav_off = 223 * CLUSTER;
    let mut wav = vec![0u8; 44];
    wav[0..4].copy_from_slice(b"RIFF");
    wav[4..8].copy_from_slice(&36u32.to_le_bytes());
    wav[8..12].copy_from_slice(b"WAVE");
    img[wav_off..wav_off + 44].copy_from_slice(&wav);

    let sqlite_off = 224 * CLUSTER;
    let mut sql = vec![0u8; 512];
    sql[0..16].copy_from_slice(b"SQLite format 3\x00");
    sql[16..18].copy_from_slice(&512u16.to_be_bytes());
    sql[28..32].copy_from_slice(&1u32.to_be_bytes());
    img[sqlite_off..sqlite_off + 512].copy_from_slice(&sql);

    let mp4_off = 225 * CLUSTER;
    let mut mp4: Vec<u8> = Vec::new();
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"ftyp");
    mp4.extend_from_slice(b"isom");
    mp4.extend_from_slice(&[0u8; 4]);
    mp4.extend_from_slice(&8u32.to_be_bytes());
    mp4.extend_from_slice(b"free");
    mp4.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
    assert_eq!(mp4.len(), 32);
    img[mp4_off..mp4_off + mp4.len()].copy_from_slice(&mp4);

    std::fs::write(path, &img).unwrap();
    pattern
}

#[test]
fn synthetic_ntfs_scan_recover_carve() {
    let dir = std::env::temp_dir().join(format!("wdr_engine_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("vol.img");
    let pattern = write_image(&img_path);
    let img = img_path.to_str().unwrap();
    let cancel = AtomicBool::new(false);

    // ---------------------------------------------------------------- scan
    let res = scan::scan_volume(
        img,
        &ScanOptions {
            check_bitmap: true,
            include_existing: false,
            include_ads: false,
        },
        &cancel,
        &|_| {},
    )
    .expect("scan should succeed");
    assert_eq!(res.boot.cluster_size, CLUSTER as u64);
    assert_eq!(res.boot.mft_record_size, REC as u32);
    assert_eq!(res.total_records, 32);
    assert_eq!(res.scanned_records, 32);

    let names: Vec<&str> = res.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"deleted.txt"), "names={:?}", names);
    assert!(names.contains(&"note.txt"));
    assert!(names.contains(&"child.dat"));
    assert!(names.contains(&"reused.bin"));
    assert!(names.contains(&"olddir"));
    assert!(names.contains(&"split.bin"), "names={:?}", names);
    assert!(!names.contains(&"alive.bin"), "active files must not be listed");
    let mft_entries = res
        .entries
        .iter()
        .filter(|e| e.record_no < 10_000_000_000)
        .count();
    assert_eq!(mft_entries, 6, "names={:?}", names);
    assert!(
        res.entries
            .iter()
            .any(|e| e.name.starts_with("carved_png_") && e.byte_start == Some(200 * CLUSTER as u64)),
        "full-volume raw scan hits missing: {:?}",
        names
    );
    assert!(res.entries.len() > 6);
    // Raw pass statistics and $Bitmap classification: the hit in used cluster
    // 30 is counted but not listed (it belongs to an existing file).
    assert_eq!(res.raw_found, res.raw_listed, "no truncation expected");
    assert!(!res.raw_truncated);
    assert_eq!(res.raw_in_use, 1, "only the PNG in used cluster 30 is in use");
    assert!(
        res.entries
            .iter()
            .all(|e| e.byte_start != Some(30 * CLUSTER as u64 + 100)),
        "in-use hit must not be listed"
    );
    let free_hit = res
        .entries
        .iter()
        .find(|e| e.byte_start == Some(200 * CLUSTER as u64))
        .expect("free raw hit");
    assert_eq!(free_hit.clusters_free, Some(true));
    // A raw hit is selectable for recovery through the same entry list.
    let raw_rep = recover::recover_entries(
        img,
        std::slice::from_ref(free_hit),
        &dir.join("raw_out"),
        false,
        &recover::RecoverOptions::default(),
        &cancel,
        &|_| {},
    )
    .expect("raw recover ok");
    assert!(raw_rep.errors.is_empty(), "errors={:?}", raw_rep.errors);
    let raw_bytes = std::fs::read(&raw_rep.files[0].path).unwrap();
    assert_eq!(raw_bytes.len(), 61);
    assert_eq!(&raw_bytes[..8], b"\x89PNG\r\n\x1a\n");

    let split = res.entries.iter().find(|e| e.name == "split.bin").unwrap();
    assert_eq!(split.size, 8192);
    assert_eq!(split.runs.len(), 2, "extension record runlist not merged");
    assert_eq!(split.runs[0].lcn, Some(110));
    assert_eq!(split.runs[1].lcn, Some(111));
    assert_eq!(split.runs[1].clusters, 1);

    let del = res.entries.iter().find(|e| e.name == "deleted.txt").unwrap();
    assert_eq!(del.size, 5000);
    assert_eq!(del.allocated, 8192);
    assert_eq!(del.parent_record, 16);
    assert_eq!(del.full_path, "docs\\deleted.txt");
    assert!(!del.resident);
    assert_eq!(del.runs.len(), 1);
    assert_eq!(del.runs[0].lcn, Some(100));
    assert_eq!(del.runs[0].clusters, 2);
    assert_eq!(del.clusters_free, Some(true));
    assert_eq!(del.modified, 133_000_000_000_000_000);

    let note = res.entries.iter().find(|e| e.name == "note.txt").unwrap();
    assert!(note.resident);
    assert_eq!(note.resident_data, b"hello world");
    assert_eq!(note.size, 11);
    assert_eq!(note.full_path, "docs\\note.txt");
    assert_eq!(note.clusters_free, None);

    let child = res.entries.iter().find(|e| e.name == "child.dat").unwrap();
    assert_eq!(child.full_path, "olddir\\child.dat");

    let reused = res.entries.iter().find(|e| e.name == "reused.bin").unwrap();
    assert_eq!(reused.clusters_free, Some(false));

    let olddir = res.entries.iter().find(|e| e.name == "olddir").unwrap();
    assert!(olddir.is_dir);
    assert_eq!(olddir.full_path, "olddir");

    // ------------------------------------------------------------ recover
    let out_dir = dir.join("out");
    let entries: Vec<MftEntry> = res
        .entries
        .iter()
        .filter(|e| !e.is_dir && (e.resident || !e.runs.is_empty()))
        .cloned()
        .collect();
    let report = recover::recover_entries(img, &entries, &out_dir, false, &recover::RecoverOptions::default(), &cancel, &|_| {})
        .expect("recover ok");
    assert!(report.errors.is_empty(), "errors={:?}", report.errors);
    assert_eq!(report.files.len(), 5);

    let rec_split = report.files.iter().find(|f| f.name == "split.bin").unwrap();
    assert_eq!(rec_split.size, 8192);
    assert_eq!(rec_split.clusters_total, 2);
    assert_eq!(rec_split.clusters_data, 2);
    let split_bytes = std::fs::read(&rec_split.path).unwrap();
    assert_eq!(split_bytes.len(), 8192);
    for i in 0..4096usize {
        assert_eq!(split_bytes[i], (i % 200) as u8 + 1);
        assert_eq!(split_bytes[4096 + i], (i % 150) as u8 + 101);
    }

    let rec_del = report.files.iter().find(|f| f.name == "deleted.txt").unwrap();
    assert_eq!(rec_del.size, 5000);
    assert_eq!(rec_del.clusters_total, 2);
    assert_eq!(rec_del.clusters_data, 2);
    assert_eq!(rec_del.clusters_ff, 0);
    assert_eq!(rec_del.clusters_zero, 0);
    assert!(rec_del.survival_percent() > 99.0);
    let got = std::fs::read(&rec_del.path).unwrap();
    assert_eq!(got.len(), 5000);
    assert_eq!(got.as_slice(), &pattern[..5000]);

    let rec_note = report.files.iter().find(|f| f.name == "note.txt").unwrap();
    assert!(rec_note.resident);
    assert_eq!(std::fs::read(&rec_note.path).unwrap(), b"hello world");

    let rec_child = report.files.iter().find(|f| f.name == "child.dat").unwrap();
    assert_eq!(rec_child.clusters_total, 1);
    assert_eq!(rec_child.clusters_data, 0);
    assert_eq!(rec_child.clusters_zero, 1);
    assert_eq!(rec_child.survival_percent(), 0.0);
    let child_bytes = std::fs::read(&rec_child.path).unwrap();
    assert_eq!(child_bytes.len(), 4096);
    assert!(child_bytes.iter().all(|&b| b == 0));

    let rec_reused = report.files.iter().find(|f| f.name == "reused.bin").unwrap();
    assert_eq!(rec_reused.clusters_total, 1);
    assert_eq!(rec_reused.clusters_data, 1);
    let reused_bytes = std::fs::read(&rec_reused.path).unwrap();
    assert!(reused_bytes[..100].iter().all(|&b| b == 0x5A));
    assert_eq!(&reused_bytes[100..108], &[0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

    // Preserve folder tree: docs\deleted.txt goes to out_tree\docs\deleted.txt
    let out_tree = dir.join("out_tree");
    let one: Vec<MftEntry> = res
        .entries
        .iter()
        .filter(|e| e.name == "deleted.txt")
        .cloned()
        .collect();
    let rtree = recover::recover_entries(img, &one, &out_tree, true, &recover::RecoverOptions::default(), &cancel, &|_| {})
        .expect("tree recover ok");
    assert_eq!(rtree.files.len(), 1);
    let tp = std::path::PathBuf::from(&rtree.files[0].path);
    assert!(
        rtree.files[0].path.ends_with(r"docs\deleted.txt"),
        "tree path {:?}",
        tp
    );

    // -------------------------------------------------------------- carve
    let cres =
        carve::carve_volume(img, true, 16 * 1024 * 1024, &cancel, &|_| {}).expect("carve ok");
    let png = cres
        .hits
        .iter()
        .find(|h| h.kind == "png" && h.start == 200 * CLUSTER as u64)
        .expect("png hit at cluster 200");
    assert_eq!(png.start, 200 * CLUSTER as u64);
    assert_eq!(png.size, 61);
    let zip = cres.hits.iter().find(|h| h.kind == "zip").expect("zip hit");
    assert_eq!(zip.start, 210 * CLUSTER as u64);
    assert_eq!(zip.size, 62);
    for (kind, start, size) in [
        ("7z", 220 * CLUSTER as u64, 32u64),
        ("bmp", 221 * CLUSTER as u64, 54),
        ("gif", 222 * CLUSTER as u64, 28),
        ("riff", 223 * CLUSTER as u64, 44),
        ("sqlite", 224 * CLUSTER as u64, 512),
        ("mp4", 225 * CLUSTER as u64, 24),
    ] {
        let h = cres.hits.iter().find(|h| h.kind == kind).unwrap_or_else(|| {
            panic!(
                "missing {} hit: {:?}",
                kind,
                cres.hits.iter().map(|h| (h.kind.clone(), h.start, h.size)).collect::<Vec<_>>()
            )
        });
        assert_eq!(h.start, start, "{} start", kind);
        assert_eq!(h.size, size, "{} size", kind);
    }
    // No unexpected kinds from the erased clusters or normal data.
    assert!(cres
        .hits
        .iter()
        .all(|h| matches!(h.kind.as_str(), "png" | "zip" | "7z" | "bmp" | "gif" | "riff" | "sqlite" | "mp4")));

    let carved_dir = dir.join("carved");
    let crep = carve::recover_hits(img, &[png.clone(), zip.clone()], &carved_dir, &recover::RecoverOptions::default(), &cancel, &|_| {})
        .expect("carve recover ok");
    assert_eq!(crep.files.len(), 2);
    let png_file = crep.files.iter().find(|f| f.name == png.name).unwrap();
    assert_eq!(std::fs::read(&png_file.path).unwrap().len(), 61);
    let zip_file = crep.files.iter().find(|f| f.name == zip.name).unwrap();
    let zb = std::fs::read(&zip_file.path).unwrap();
    assert_eq!(zb.len(), 62);
    assert_eq!(&zb[..4], b"PK\x03\x04");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn carve_free_runs_bitmap() {
    // byte0 0x03: clusters 0..=1 used, 2..=7 free
    // byte1 0x3C: clusters 8..=9 free, 10..=13 used, 14..=15 free
    let bitmap = [0b0000_0011u8, 0b0011_1100];
    let runs = carve::free_cluster_runs(&bitmap, 16);
    assert_eq!(runs, vec![(2, 8), (14, 2)]);
}


#[test]
fn salvage_finds_needle_and_saves_window() {
    use std::io::{Seek, SeekFrom, Write};
    let dir = std::env::temp_dir().join(format!("wdr_salvage_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("vol.img");
    write_image(&img_path);
    let needle = b"flash_attn-2.9.2.post3";
    {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&img_path)
            .unwrap();
        f.seek(SeekFrom::Start(300 * CLUSTER as u64 + 100)).unwrap();
        f.write_all(needle).unwrap();
    }
    let img = img_path.to_str().unwrap();
    let out = dir.join("salv");
    let cancel = AtomicBool::new(false);
    let opts = SalvageOptions {
        needle: "flash_attn-2.9.2.post3".to_string(),
        passes: 2,
        back_bytes: 1024,
        forward_bytes: 4096,
        free_only: true,
        search_utf16: false,
    };
    let res = salvage::salvage_volume(img, &opts, &out, &cancel, &|_| {}).expect("salvage ok");
    assert_eq!(res.saved.len(), 1, "same interval must not be saved twice");
    assert!(res.hits >= 2, "both passes should see the needle: {}", res.hits);
    let s = &res.saved[0];
    assert_eq!(s.hit_offset, 300 * CLUSTER as u64 + 100);
    let data = std::fs::read(&s.file).unwrap();
    assert_eq!(data.len(), 1024 + 4096);
    assert_eq!(&data[1024..1024 + needle.len()], needle);
    assert_eq!(s.saved_bytes, data.len() as u64);
    // UTF-16LE search as well.
    let out2 = dir.join("salv2");
    let opts2 = SalvageOptions {
        needle: "MAGICWORD".to_string(),
        passes: 1,
        back_bytes: 64,
        forward_bytes: 64,
        free_only: true,
        search_utf16: true,
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&img_path)
        .unwrap();
    let utf16: Vec<u8> = "MAGICWORD".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    f.seek(SeekFrom::Start(400 * CLUSTER as u64 + 8)).unwrap();
    f.write_all(&utf16).unwrap();
    drop(f);
    let res2 = salvage::salvage_volume(img, &opts2, &out2, &cancel, &|_| {}).expect("salvage2 ok");
    assert!(res2.saved.iter().any(|h| h.hit_offset == 400 * CLUSTER as u64 + 8));
    let _ = std::fs::remove_dir_all(&dir);
}


// ------------------------------------------- parallel chunk boundary test

fn t_png() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    v.extend_from_slice(&13u32.to_be_bytes());
    v.extend_from_slice(b"IHDR");
    v.extend_from_slice(&[0u8; 13]);
    v.extend_from_slice(&[0u8; 4]);
    v.extend_from_slice(&4u32.to_be_bytes());
    v.extend_from_slice(b"IDAT");
    v.extend_from_slice(&[1, 2, 3, 4]);
    v.extend_from_slice(&[0u8; 4]);
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend_from_slice(b"IEND");
    v.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    assert_eq!(v.len(), 61);
    v
}

fn t_zip(payload: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.extend_from_slice(b"PK\x03\x04");
    v.extend_from_slice(&20u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&(payload as u32).to_le_bytes());
    v.extend_from_slice(&(payload as u32).to_le_bytes());
    v.extend_from_slice(&5u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(b"a.txt");
    v.extend_from_slice(&vec![0x41u8; payload]);
    v.extend_from_slice(b"PK\x05\x06");
    v.extend_from_slice(&[0u8; 18]);
    v
}

fn t_jpg() -> Vec<u8> {
    let mut v: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    v.extend_from_slice(b"JFIF\0");
    v.extend_from_slice(&[1, 1, 0, 0, 1, 0, 1, 0, 0]);
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

fn t_7z() -> Vec<u8> {
    let mut v = vec![0u8; 32];
    v[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    v[7] = 4;
    v[12..20].copy_from_slice(&100u64.to_le_bytes());
    v[20..28].copy_from_slice(&50u64.to_le_bytes());
    v
}

fn t_bmp() -> Vec<u8> {
    let mut v = vec![0u8; 54];
    v[0..2].copy_from_slice(b"BM");
    v[2..6].copy_from_slice(&54u32.to_le_bytes());
    v[10..14].copy_from_slice(&54u32.to_le_bytes());
    v[14..18].copy_from_slice(&40u32.to_le_bytes());
    v
}

fn t_gif() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.extend_from_slice(b"GIF89a");
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.push(0x00);
    v.push(0);
    v.push(0);
    v.push(0x2C);
    v.extend_from_slice(&[0u8; 8]);
    v.push(0x00);
    v.push(0x02);
    v.push(0x01);
    v.push(0x00);
    v.push(0x00);
    v.push(0x3B);
    assert_eq!(v.len(), 28);
    v
}

fn t_wav() -> Vec<u8> {
    let mut v = vec![0u8; 44];
    v[0..4].copy_from_slice(b"RIFF");
    v[4..8].copy_from_slice(&36u32.to_le_bytes());
    v[8..12].copy_from_slice(b"WAVE");
    v
}

fn t_sqlite() -> Vec<u8> {
    let mut v = vec![0u8; 512];
    v[0..16].copy_from_slice(b"SQLite format 3\0");
    v[16..18].copy_from_slice(&512u16.to_be_bytes());
    v[28..32].copy_from_slice(&1u32.to_be_bytes());
    v
}

fn t_mp4() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.extend_from_slice(&16u32.to_be_bytes());
    v.extend_from_slice(b"ftyp");
    v.extend_from_slice(b"isom");
    v.extend_from_slice(&[0u8; 4]);
    v.extend_from_slice(&8u32.to_be_bytes());
    v.extend_from_slice(b"free");
    v.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
    assert_eq!(v.len(), 32);
    v
}

#[test]
fn parallel_carve_across_chunk_boundaries() {
    use burrowrecover::carve;
    use burrowrecover::volume::Volume;

    let dir = std::env::temp_dir().join(format!("wdr_boundary_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("big.img");
    let mb8 = 8 * 1024 * 1024usize;
    let total = 10 * mb8;
    let mut img = vec![0u8; total];

    // One object per 8 MiB chunk boundary (no overlaps), most straddling it.
    // (kind, file start offset, bytes written, expected detected size)
    let cases: Vec<(&str, usize, Vec<u8>, u64)> = vec![
        ("png", mb8 - 20, t_png(), 61),
        ("7z", 2 * mb8 - 12, t_7z(), 182), // 32 header + next header offset 100 + size 50
        ("bmp", 3 * mb8 - 5, t_bmp(), 54),
        ("gif", 4 * mb8 - 10, t_gif(), 28),
        ("zip", 5 * mb8 - 10, t_zip(200), 257), // EOCD lies beyond the boundary
        ("mp4", 6 * mb8 - 4, t_mp4(), 24),      // ftyp exactly on the boundary
        ("mp4", 7 * mb8 - 2, t_mp4(), 24),      // size field straddles the boundary
        ("riff", 8 * mb8 - 30, t_wav(), 44),
        ("sqlite", 9 * mb8 - 40, t_sqlite(), 512),
        ("jpg", 2 * mb8 + 12345, t_jpg(), 22),
        ("zip", 0, t_zip(10), 67), // very first bytes of the volume
    ];
    for (_, off, bytes, _) in &cases {
        img[*off..*off + bytes.len()].copy_from_slice(bytes);
    }
    std::fs::write(&img_path, &img).unwrap();

    let vol = Volume::open(img_path.to_str().unwrap()).unwrap();
    let cancel = AtomicBool::new(false);
    let res = carve::carve_runs(
        &vol,
        4096,
        &[(0u64, (total / 4096) as u64)],
        512 * 1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .expect("carve ok");

    for (kind, off, _bytes, expected) in &cases {
        let h = res
            .hits
            .iter()
            .find(|h| h.kind == *kind && h.start == *off as u64)
            .unwrap_or_else(|| {
                panic!(
                    "missing {} at {:#X}; hits={:?}",
                    kind,
                    off,
                    res.hits
                        .iter()
                        .map(|h| (h.kind.clone(), h.start, h.size))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(h.size, *expected, "{} size at {:#X}", kind, off);
    }
    assert_eq!(res.scanned_bytes, total as u64);
    assert_eq!(res.total_found, res.hits.len(), "no truncation expected");
    assert_eq!(res.in_use, 0);
    assert!(!res.truncated);

    let _ = std::fs::remove_dir_all(&dir);
}


// ------------------------------------------- forward terminator search cache

fn t_zip_local_header() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.extend_from_slice(b"PK\x03\x04");
    v.extend_from_slice(&20u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&5u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(b"a.txt");
    assert_eq!(v.len(), 35);
    v
}

#[test]
fn terminator_cache_reads_forward_region_once() {
    use burrowrecover::carve;
    use burrowrecover::volume::Volume;
    use std::time::Instant;

    let dir = std::env::temp_dir().join(format!("wdr_termcache_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("cache.img");
    let mb = 1024 * 1024usize;
    let total = 48 * mb;
    let mut img = vec![0u8; total];

    // 6000 ZIP local headers inside the first 8 MiB chunk and a single EOCD at
    // 44 MiB. Every header needs the same forward search for the EOCD; with the
    // per-worker terminator cache that region is read once (about 36 MiB)
    // instead of once per header (about 216 GiB).
    let n_sigs = 6000usize;
    let step = (8 * mb - 8192) / n_sigs;
    let hdr = t_zip_local_header();
    let mut starts: Vec<usize> = Vec::with_capacity(n_sigs);
    for i in 0..n_sigs {
        let off = 4096 + i * step;
        img[off..off + hdr.len()].copy_from_slice(&hdr);
        starts.push(off);
    }
    let eocd_off = 44 * mb;
    img[eocd_off..eocd_off + 4].copy_from_slice(b"PK\x05\x06");
    std::fs::write(&img_path, &img).unwrap();

    let vol = Volume::open(img_path.to_str().unwrap()).unwrap();
    let cancel = AtomicBool::new(false);
    let t0 = Instant::now();
    let res = carve::carve_runs(
        &vol,
        4096,
        &[(0u64, (total / 4096) as u64)],
        512 * 1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .expect("carve ok");
    let elapsed = t0.elapsed();

    assert_eq!(res.hits.len(), n_sigs, "every local header must be validated");
    for off in &starts {
        let h = res
            .hits
            .iter()
            .find(|h| h.kind == "zip" && h.start == *off as u64)
            .unwrap_or_else(|| panic!("missing zip hit at {:#X}", off));
        assert_eq!(h.size, (eocd_off + 22 - off) as u64);
    }
    assert_eq!(res.total_found, n_sigs);
    assert!(!res.truncated);
    assert!(
        elapsed.as_secs() < 30,
        "forward search was not cached: {:?}",
        elapsed
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------- custom file types (filetypes.txt)

#[test]
fn custom_filetype_carving() {
    use burrowrecover::carve;
    use burrowrecover::filetypes::{set_custom_types, CustomType};
    use burrowrecover::volume::Volume;

    let dir = std::env::temp_dir().join(format!("wdr_custom_ft_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("ft.img");
    let total = 1024 * 1024usize;
    let mut img = vec![0u8; total];

    // object: signature "MYFMT" + payload + end marker "END!"
    let mut obj: Vec<u8> = Vec::new();
    obj.extend_from_slice(b"MYFMT");
    obj.extend_from_slice(&[0x41u8; 100]);
    obj.extend_from_slice(b"END!");
    let off = 5000usize;
    img[off..off + obj.len()].copy_from_slice(&obj);
    std::fs::write(&img_path, &img).unwrap();

    let vol = Volume::open(img_path.to_str().unwrap()).unwrap();
    let cancel = AtomicBool::new(false);
    let r1 = carve::carve_runs(
        &vol,
        4096,
        &[(0u64, (total / 4096) as u64)],
        512 * 1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .unwrap();
    assert!(r1.hits.iter().all(|h| h.kind != "myf"), "no custom type registered yet");

    set_custom_types(vec![CustomType {
        id: "myf".to_string(),
        ext: "myf".to_string(),
        sig: b"MYFMT".iter().map(|&b| Some(b)).collect(),
        sig_offset: 0,
        end: b"END!".iter().map(|&b| Some(b)).collect(),
        max_size: 0,
        description: String::new(),
    }]);
    let r2 = carve::carve_runs(
        &vol,
        4096,
        &[(0u64, (total / 4096) as u64)],
        512 * 1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .unwrap();
    let h = r2
        .hits
        .iter()
        .find(|h| h.kind == "myf")
        .expect("custom hit expected");
    assert_eq!(h.start, off as u64);
    assert_eq!(h.size, obj.len() as u64);
    assert_eq!(h.ext, "myf");
    assert!(h.name.starts_with("carved_myf_"));

    set_custom_types(Vec::new());
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------- recovery options

#[test]
fn conflict_policies() {
    use burrowrecover::recover::{resolve_dest, NameConflict};

    let dir = std::env::temp_dir().join(format!("wdr_conflict_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let existing = dir.join("a.txt");
    std::fs::write(&existing, b"12345").unwrap();

    // no conflict -> plain path for every policy
    assert_eq!(
        resolve_dest(&dir, "new.txt", 0, 10, NameConflict::Skip),
        Some(dir.join("new.txt"))
    );

    // Rename -> numbered alternative
    let r = resolve_dest(&dir, "a.txt", 0, 10, NameConflict::Rename).unwrap();
    assert_ne!(r, existing);
    assert!(r.exists() == false);

    // Skip -> None
    assert!(resolve_dest(&dir, "a.txt", 0, 10, NameConflict::Skip).is_none());

    // Overwrite -> same path
    assert_eq!(
        resolve_dest(&dir, "a.txt", 0, 10, NameConflict::Overwrite),
        Some(existing.clone())
    );

    // OverwriteSmaller: existing (5) < new (10) -> overwrite; new (3) -> skip
    assert_eq!(
        resolve_dest(&dir, "a.txt", 0, 10, NameConflict::OverwriteSmaller),
        Some(existing.clone())
    );
    assert!(resolve_dest(&dir, "a.txt", 0, 3, NameConflict::OverwriteSmaller).is_none());

    // OverwriteBigger: existing (5) > new (3) -> overwrite; new (10) -> skip
    assert_eq!(
        resolve_dest(&dir, "a.txt", 0, 3, NameConflict::OverwriteBigger),
        Some(existing.clone())
    );
    assert!(resolve_dest(&dir, "a.txt", 0, 10, NameConflict::OverwriteBigger).is_none());

    // OverwriteOlder: existing file modified now; an entry modified in 1970 is older -> skip
    // FILETIME for 1970-01-01 = 11644473600 s * 10^7
    assert!(resolve_dest(&dir, "a.txt", 116444736000000000, 10, NameConflict::OverwriteOlder).is_none());
    // unknown timestamps -> overwrite
    assert_eq!(
        resolve_dest(&dir, "a.txt", 0, 10, NameConflict::OverwriteOlder),
        Some(existing.clone())
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------- image creation + range syntax

#[test]
fn image_creation_and_range_view() {
    use burrowrecover::image;
    use burrowrecover::volume::Volume;

    let dir = std::env::temp_dir().join(format!("wdr_image_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("src.img");
    write_image(&img_path);
    let img = std::fs::read(&img_path).unwrap();
    let out_path = dir.join("copy.img");

    let cancel = AtomicBool::new(false);
    let rep = image::create_image(
        img_path.to_str().unwrap(),
        &out_path,
        None,
        0x00,
        &cancel,
        &|_| {},
    )
    .expect("image creation");
    assert_eq!(rep.bytes, img.len() as u64);
    assert_eq!(rep.bad_chunks, 0);
    let copied = std::fs::read(&out_path).unwrap();
    assert_eq!(copied, img, "image must be byte-identical");

    // range view: path@offset+size
    let range_path = format!("{}@0x1000+0x2000", img_path.to_str().unwrap());
    let vol = Volume::open(&range_path).unwrap();
    assert_eq!(vol.base, 0x1000);
    assert_eq!(vol.size, 0x2000);
    let mut buf = vec![0u8; 64];
    let n = vol.read_at(0, &mut buf).unwrap();
    assert_eq!(n, 64);
    assert_eq!(&buf[..], &img[0x1000..0x1000 + 64]);

    // a boot-aligned range (offset 0) is a valid scan target
    let range2 = format!("{}@0+0x100000", img_path.to_str().unwrap());
    let (v2, fsdet) = burrowrecover::fsdetect::open_any(&range2).unwrap();
    assert_eq!(fsdet.name, "NTFS");
    assert_eq!(v2.size, 0x100000);

    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------- lost partition scan

#[test]
fn partition_scan_finds_ntfs() {
    use burrowrecover::partition;

    let dir = std::env::temp_dir().join(format!("wdr_part_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("part.img");
    write_image(&img_path);
    let mut img = std::fs::read(&img_path).unwrap();
    // boot signature required by the partition scanner
    img[510] = 0x55;
    img[511] = 0xAA;
    std::fs::write(&img_path, &img).unwrap();

    let cancel = AtomicBool::new(false);
    let ps = partition::scan_partitions(img_path.to_str().unwrap(), &cancel, &|_| {}).unwrap();
    let hit = ps
        .hits
        .iter()
        .find(|h| h.kind == "NTFS" && h.offset == 0)
        .expect("NTFS hit at offset 0");
    assert_eq!(hit.size, img.len() as u64);

    // write an MBR partition entry pointing at offset 1 MiB and place a copy
    // of the NTFS boot sector there; the partition scan must report both.
    let mut img2 = img.clone();
    img2.resize(2 * 1024 * 1024, 0);
    let p_off = 1024 * 1024usize;
    img2[p_off..p_off + 512].copy_from_slice(&img[0..512]);
    // MBR entry 1: type 0x07, LBA start = p_off/512, sectors = 2048
    img2[446 + 4] = 0x07;
    img2[446 + 8..446 + 12].copy_from_slice(&((p_off / 512) as u32).to_le_bytes());
    img2[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
    img2[510] = 0x55;
    img2[511] = 0xAA;
    let img2_path = dir.join("part2.img");
    std::fs::write(&img2_path, &img2).unwrap();
    let ps2 = partition::scan_partitions(img2_path.to_str().unwrap(), &cancel, &|_| {}).unwrap();
    assert!(ps2.hits.iter().any(|h| h.source == "MBR" && h.offset == p_off as u64));
    // ------------------------------------------- regression tests for bugfixes
    assert!(ps2.hits.iter().any(|h| h.kind == "NTFS" && h.offset == p_off as u64));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn include_existing_lists_live_ntfs_and_preserves_timestamps() {
    let dir = std::env::temp_dir().join(format!("wdr_existing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("vol.img");
    write_image(&img_path);
    let img = img_path.to_str().unwrap();
    let cancel = AtomicBool::new(false);

    let res = scan::scan_volume(
        img,
        &ScanOptions {
            check_bitmap: true,
            include_existing: true,
            include_ads: false,
        },
        &cancel,
        &|_| {},
    )
    .expect("scan with include_existing");
    let alive = res
        .entries
        .iter()
        .find(|e| e.name == "alive.bin")
        .expect("alive.bin must be listed when include_existing=true");
    assert!(!alive.deleted);
    assert_eq!(alive.size, 100);

    let rep = recover::recover_entries(
        img,
        std::slice::from_ref(alive),
        &dir.join("out"),
        false,
        &recover::RecoverOptions::default(),
        &cancel,
        &|_| {},
    )
    .expect("recover alive.bin");
    assert_eq!(rep.files.len(), 1);
    let got = std::fs::read(&rep.files[0].path).unwrap();
    assert_eq!(got.len(), 100);
    assert!(got.iter().all(|&b| b == 0x33));
    // Verify timestamp was applied (133_000_000_000_000_000 FILETIME ~ year 2022).
    let meta = std::fs::metadata(&rep.files[0].path).unwrap();
    let mtime = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(mtime, 1_655_526_400);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extension_record_garbage_size_does_not_corrupt_base_size() {
    let dir = std::env::temp_dir().join(format!("wdr_ext_size_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("vol.img");
    write_image(&img_path);

    // Corrupt offsets 40..56 of the extension record (record 24, start_vcn == 1)
    // with huge bogus numbers; real_size on record 23 (8192) must remain intact.
    let mut raw = std::fs::read(&img_path).unwrap();
    let mft_base = MFT_LCN as usize * CLUSTER;
    let rec24 = mft_base + 24 * REC;
    // Attribute 0 starts at offset 56; its non-resident header offsets +40..+56:
    raw[rec24 + 56 + 40..rec24 + 56 + 56].fill(0x7F);
    std::fs::write(&img_path, &raw).unwrap();

    let cancel = AtomicBool::new(false);
    let res = scan::scan_volume(
        img_path.to_str().unwrap(),
        &ScanOptions::default(),
        &cancel,
        &|_| {},
    )
    .expect("scan ok");
    let split = res
        .entries
        .iter()
        .find(|e| e.name == "split.bin")
        .expect("split.bin");
    assert_eq!(split.size, 8192, "extension record must not corrupt size");
    assert_eq!(split.runs.len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn carve_real_multifile_zip_and_exif_jpeg() {
    use burrowrecover::volume::Volume;

    let dir = std::env::temp_dir().join(format!("wdr_zip_jpg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("media.img");
    let mut img = vec![0u8; 512 * 1024];

    // Build a real 2-file ZIP with proper Central Directory + EOCD.
    let mut zip: Vec<u8> = Vec::new();
    let lfh1_off = 0u32;
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes()); // version (4..6)
    zip.extend_from_slice(&[0u8; 12]); // flags/method/time/date/crc (6..18)
    zip.extend_from_slice(&3u32.to_le_bytes()); // comp size (18..22)
    zip.extend_from_slice(&3u32.to_le_bytes()); // uncomp size (22..26)
    zip.extend_from_slice(&5u16.to_le_bytes()); // fn len (26..28)
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len (28..30)
    zip.extend_from_slice(b"a.txt");
    zip.extend_from_slice(b"abc");

    let lfh2_off = zip.len() as u32;
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes()); // version (4..6)
    zip.extend_from_slice(&[0u8; 12]); // flags/method/time/date/crc (6..18)
    zip.extend_from_slice(&4u32.to_le_bytes()); // comp size (18..22)
    zip.extend_from_slice(&4u32.to_le_bytes()); // uncomp size (22..26)
    zip.extend_from_slice(&5u16.to_le_bytes()); // fn len (26..28)
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len (28..30)
    zip.extend_from_slice(b"b.txt");
    zip.extend_from_slice(b"defg");

    let cd_off = zip.len() as u32;
    for (name, lfh) in [(b"a.txt", lfh1_off), (b"b.txt", lfh2_off)] {
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes()); // ver made by
        zip.extend_from_slice(&20u16.to_le_bytes()); // ver needed
        zip.extend_from_slice(&[0u8; 20]);
        zip.extend_from_slice(&5u16.to_le_bytes()); // fn len
        zip.extend_from_slice(&[0u8; 12]);
        zip.extend_from_slice(&lfh.to_le_bytes()); // rel offset
        zip.extend_from_slice(name);
    }
    let cd_size = zip.len() as u32 - cd_off;
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&[0u8; 4]);
    zip.extend_from_slice(&2u16.to_le_bytes());
    zip.extend_from_slice(&2u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_off.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    img[4096..4096 + zip.len()].copy_from_slice(&zip);

    // Build a JPEG with an APP1 EXIF segment containing an embedded thumbnail (FF D8 ... FF D9).
    let mut jpg: Vec<u8> = vec![0xFF, 0xD8];
    let mut app1_payload = b"Exif\0\0".to_vec();
    app1_payload.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0x11, 0x22, 0xFF, 0xD9]);
    let app1_len = (app1_payload.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xE1]);
    jpg.extend_from_slice(&app1_len.to_be_bytes());
    jpg.extend_from_slice(&app1_payload);
    // SOS header (len 4) + scan data + final EOI.
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xFF, 0xD9]);
    img[65536..65536 + jpg.len()].copy_from_slice(&jpg);

    std::fs::write(&img_path, &img).unwrap();
    let vol = Volume::open(img_path.to_str().unwrap()).unwrap();
    let cancel = AtomicBool::new(false);
    let res = carve::carve_runs(
        &vol,
        4096,
        &[(0, (img.len() / 4096) as u64)],
        16 * 1024 * 1024,
        None,
        &cancel,
        &|_| {},
    )
    .expect("carve ok");

    let zips: Vec<_> = res.hits.iter().filter(|h| h.kind == "zip").collect();
    assert_eq!(zips.len(), 1, "internal LFH must not produce duplicate ZIP hits: {:?}", zips);
    assert_eq!(zips[0].start, 4096);
    assert_eq!(zips[0].size, zip.len() as u64);

    let j = res
        .hits
        .iter()
        .find(|h| h.kind == "jpg" && h.start == 65536)
        .expect("main JPEG hit");
    assert_eq!(j.size, jpg.len() as u64, "EXIF thumbnail FF D9 must not truncate JPEG");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn image_creation_raw_disk_and_range_clamping() {
    use burrowrecover::image;
    use burrowrecover::volume::Volume;

    let dir = std::env::temp_dir().join(format!("wdr_raw_img_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src_path = dir.join("disk.img");
    let mut disk = vec![0x5Au8; 64 * 1024];
    disk[510] = 0x55;
    disk[511] = 0xAA; // MBR signature only — no recognizable FS at offset 0
    std::fs::write(&src_path, &disk).unwrap();

    let out_path = dir.join("disk_copy.img");
    let cancel = AtomicBool::new(false);
    let rep = image::create_image(
        src_path.to_str().unwrap(),
        &out_path,
        None,
        0xFF,
        &cancel,
        &|_| {},
    )
    .expect("raw non-FS image creation must succeed");
    assert_eq!(rep.bytes, disk.len() as u64);
    assert_eq!(std::fs::read(&out_path).unwrap(), disk);

    // Range-limited image file read must clamp strictly to limit.
    let range_path = format!("{}@0x1000+0x100", src_path.to_str().unwrap());
    let vol = Volume::open(&range_path).unwrap();
    let mut buf = vec![0u8; 4096];
    let n = vol.read_at(0, &mut buf).unwrap();
    assert_eq!(n, 0x100, "read_at must clamp to range limit");
    assert_eq!(vol.read_at(0x100, &mut buf).unwrap(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn partition_scan_ebr_and_chunk_boundary() {
    use burrowrecover::partition;

    let dir = std::env::temp_dir().join(format!("wdr_ebr_bnd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("ebr.img");
    let mb8 = 8 * 1024 * 1024usize;
    let mut img = vec![0u8; mb8 + 64 * 1024];

    // MBR entry 1: extended partition (0x05) starting at LBA 2048.
    img[510] = 0x55;
    img[511] = 0xAA;
    img[446 + 4] = 0x05;
    img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
    // EBR at LBA 2048: logical partition (0x07) at rel LBA 64 (abs 2112), size 2000 sectors.
    let ebr = 2048 * 512;
    img[ebr + 446 + 4] = 0x07;
    img[ebr + 446 + 8..ebr + 446 + 12].copy_from_slice(&64u32.to_le_bytes());
    img[ebr + 446 + 12..ebr + 446 + 16].copy_from_slice(&2000u32.to_le_bytes());
    img[ebr + 510] = 0x55;
    img[ebr + 511] = 0xAA;

    // Place an Ext superblock straddling the 8 MiB chunk boundary:
    // fs_start = 8 MiB - 512 -> superblock at 8 MiB + 512.
    let fs_start = mb8 - 512;
    let sb = fs_start + 1024;
    img[sb..sb + 4].copy_from_slice(&128u32.to_le_bytes()); // inodes
    img[sb + 4..sb + 8].copy_from_slice(&4096u32.to_le_bytes()); // blocks
    img[sb + 24..sb + 28].copy_from_slice(&0u32.to_le_bytes()); // log bs
    img[sb + 32..sb + 36].copy_from_slice(&4096u32.to_le_bytes()); // bpg
    img[sb + 40..sb + 44].copy_from_slice(&128u32.to_le_bytes()); // ipg
    img[sb + 0x38..sb + 0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());

    std::fs::write(&img_path, &img).unwrap();
    let cancel = AtomicBool::new(false);
    let ps = partition::scan_partitions(img_path.to_str().unwrap(), &cancel, &|_| {}).unwrap();
    assert!(
        ps.hits
            .iter()
            .any(|h| h.source == "MBR" && h.offset == 2112 * 512 && h.size == 2000 * 512),
        "logical EBR partition missing: {:?}",
        ps.hits
    );
    assert!(
        ps.hits
            .iter()
            .any(|h| h.kind == "Ext" && h.offset == fs_start as u64),
        "Ext superblock crossing 8 MiB boundary missing: {:?}",
        ps.hits
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn preview_decodes_image_larger_than_64k() {
    use burrowrecover::preview;

    let dir = std::env::temp_dir().join(format!("wdr_pv_big_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("vol.img");
    write_image(&img_path);

    // Create a valid BMP > 64 KiB (200x120x3 + 54 = 72054 bytes) and place it at cluster 250.
    let w = 200u32;
    let h = 120u32;
    let row = ((w * 3 + 3) & !3) as usize;
    let pix_len = row * h as usize;
    let bmp_len = 54 + pix_len;
    assert!(bmp_len > preview::PREVIEW_MAX);
    let mut bmp = vec![0u8; bmp_len];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&(bmp_len as u32).to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&w.to_le_bytes());
    bmp[22..26].copy_from_slice(&h.to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    bmp[54..].fill(0x88);

    let mut raw = std::fs::read(&img_path).unwrap();
    let off = 250 * CLUSTER;
    raw[off..off + bmp.len()].copy_from_slice(&bmp);
    std::fs::write(&img_path, &raw).unwrap();

    let e = MftEntry {
        record_no: 999,
        seq: 0,
        is_dir: false,
        name: "big.bmp".to_string(),
        namespace: 0,
        parent_record: 0,
        parent_seq: 0,
        full_path: "big.bmp".to_string(),
        size: bmp.len() as u64,
        allocated: bmp.len() as u64,
        created: 0,
        modified: 0,
        accessed: 0,
        file_flags: 0,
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
        byte_start: Some(off as u64),
        byte_len: bmp.len() as u64,
    };

    let (pv, decoded, err) =
        preview::load_preview_entry(img_path.to_str().unwrap(), &e, true).expect("load_preview_entry");
    assert!(err.is_none(), "unexpected decode err: {:?}", err);
    let (dw, dh, _) = decoded.expect("image must decode");
    assert_eq!((dw, dh), (200, 120));
    assert_eq!(pv.bytes.len(), preview::PREVIEW_MAX);
    assert!(pv.truncated);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lznt1_compressed_ntfs_recovery_roundtrip() {
    // Build a synthetic LZNT1 compressed stream: one compressed chunk decoding to 4096 bytes of 'A'.
    // Chunk: flags=0x02 (token0 literal 'A', token1 back-ref disp=1, len=4095)
    // Wait: at rel=1, disp_bits=4, len_bits=12, max len = 4095+3 = 4098!
    // token = ((disp - 1) << 12) | (4095 - 3) = 4092 = 0x0FFC
    let mut comp = vec![0u8; 2]; // header placeholder
    comp.push(0x02); // bit0=literal, bit1=backref
    comp.push(b'A');
    comp.extend_from_slice(&0x0FFCu16.to_le_bytes());
    let chunk_payload_len = comp.len() - 2;
    let hdr = 0xB000u16 | ((chunk_payload_len - 1) as u16);
    comp[0..2].copy_from_slice(&hdr.to_le_bytes());
    comp.extend_from_slice(&0u16.to_le_bytes()); // end terminator

    let dec = burrowrecover::ntfs::decompress_lznt1(&comp, 4096).expect("decompress ok");
    assert_eq!(dec.len(), 4096);
    assert!(dec.iter().all(|&b| b == b'A'));

    // Also test end-to-end compressed recovery via recover_entries (1 real cluster + 15 sparse clusters).
    let dir = std::env::temp_dir().join(format!("wdr_lznt1_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img_path = dir.join("vol.img");
    write_image(&img_path);
    let mut raw = std::fs::read(&img_path).unwrap();
    let lcn = 350usize;
    raw[lcn * CLUSTER..lcn * CLUSTER + comp.len()].copy_from_slice(&comp);
    std::fs::write(&img_path, &raw).unwrap();

    let e = MftEntry {
        record_no: 500,
        seq: 1,
        is_dir: false,
        name: "compressed.txt".to_string(),
        namespace: 3,
        parent_record: 5,
        parent_seq: 1,
        full_path: "compressed.txt".to_string(),
        size: 4096,
        allocated: 4096,
        created: 0,
        modified: 0,
        accessed: 0,
        file_flags: 0,
        resident: false,
        resident_data: Vec::new(),
        runs: vec![
            burrowrecover::ntfs::DataRun { lcn: Some(lcn as u64), clusters: 1 },
            burrowrecover::ntfs::DataRun { lcn: None, clusters: 15 },
        ],
        start_vcn: 0,
        data_compressed: true,
        data_encrypted: false,
        deleted: true,
        compression_unit: 4,
        stream_name: String::new(),
        symlink_target: String::new(),
        clusters_free: Some(true),
        byte_start: None,
        byte_len: 0,
    };
    let cancel = AtomicBool::new(false);
    let rep = recover::recover_entries(
        img_path.to_str().unwrap(),
        &[e],
        &dir.join("out"),
        false,
        &recover::RecoverOptions::default(),
        &cancel,
        &|_| {},
    )
    .expect("compressed recover ok");
    assert_eq!(rep.files.len(), 1);
    let got = std::fs::read(&rep.files[0].path).unwrap();
    assert_eq!(got.len(), 4096);
    assert!(got.iter().all(|&b| b == b'A'));

    let _ = std::fs::remove_dir_all(&dir);
}
