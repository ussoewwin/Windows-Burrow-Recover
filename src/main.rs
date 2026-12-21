#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use burrowrecover::app;

/// Window icon embedded from app.ico at compile time.
const ICON_BYTES: &[u8] = include_bytes!("../app.ico");

fn load_window_icon() -> Option<egui::IconData> {
    let dir = ico::IconDir::read(std::io::Cursor::new(ICON_BYTES)).ok()?;
    let entry = dir
        .entries()
        .iter()
        .max_by_key(|e| (e.width() as u64) * (e.height() as u64))?;
    let img = entry.decode().ok()?;
    Some(egui::IconData {
        rgba: img.rgba_data().to_vec(),
        width: img.width(),
        height: img.height(),
    })
}

fn run_probe(args: &[String]) -> i32 {
    use burrowrecover::recover;
    use burrowrecover::scan::{self, ScanOptions};
    use burrowrecover::winutil;
    use std::sync::atomic::AtomicBool;

    let vol = args.get(2).cloned().unwrap_or_else(|| "C:".to_string());
    let out_file = args.get(3).cloned();
    let mut lines: Vec<String> = Vec::new();
    let mut say = |s: String| {
        println!("{}", s);
        lines.push(s);
    };

    say(format!(
        "probe admin={} volume={} version={}",
        winutil::is_admin(),
        vol,
        env!("CARGO_PKG_VERSION")
    ));
    if let Ok((v, _fs)) = burrowrecover::fsdetect::open_any(&vol) {
        let names = v.alt_readers();
        let tests = v.alt_self_test();
        say(format!("alt_readers={:?} self_test={:?}", names, tests));
    }
    let cancel = AtomicBool::new(false);
    let opts = ScanOptions {
        check_bitmap: true,
        include_existing: false,
        include_ads: false,
    };
    let last_report = std::cell::Cell::new(0u64);
    let res = scan::scan_volume(&vol, &opts, &cancel, &|p| {
        if p.done == 0 || p.done >= last_report.get().saturating_add(250_000) {
            println!(
                "progress stage={} done={} total={} found={}",
                p.stage, p.done, p.total, p.found
            );
            last_report.set(p.done);
        }
    });
    let code = match res {
        Ok(sr) => {
            let resident = sr.entries.iter().filter(|e| e.resident && !e.is_dir).count();
            let nonresident = sr
                .entries
                .iter()
                .filter(|e| !e.resident && !e.is_dir && !e.runs.is_empty())
                .count();
            let dirs = sr.entries.iter().filter(|e| e.is_dir).count();
            say(format!(
                "scan_ok total_records={} scanned={} deleted={} files_resident={} files_nonresident={} dirs={}",
                sr.total_records,
                sr.scanned_records,
                sr.entries.len(),
                resident,
                nonresident,
                dirs
            ));
            if let Some(big) = sr
                .entries
                .iter()
                .filter(|e| !e.is_dir && !e.resident && !e.runs.is_empty())
                .max_by_key(|e| e.size)
            {
                say(format!(
                    "largest name={:?} path={:?} size={} runs={} clusters_free={:?}",
                    big.name, big.full_path, big.size, big.runs.len(), big.clusters_free
                ));
            }
            if let Some(e) = sr
                .entries
                .iter()
                .filter(|e| !e.is_dir && !e.resident && !e.runs.is_empty() && e.size > 0)
                .max_by_key(|e| e.size)
            {
                say(format!(
                    "recover_target name={:?} path={:?} size={} runs={} clusters_free={:?}",
                    e.name, e.full_path, e.size, e.runs.len(), e.clusters_free
                ));
                let out = std::env::temp_dir().join("dr_probe_out");
                let _ = std::fs::create_dir_all(&out);
                let c2 = AtomicBool::new(false);
                match recover::recover_entries(
                    &vol,
                    std::slice::from_ref(e),
                    &out,
                    true,
                    &recover::RecoverOptions::default(),
                    &c2,
                    &|_| {},
                ) {
                    Ok(rep) => {
                        for f in &rep.files {
                            say(format!(
                                "recover_ok file={:?} size={} clusters_total={} data={} ff={} zero={} survival={:.2}%",
                                f.path,
                                f.size,
                                f.clusters_total,
                                f.clusters_data,
                                f.clusters_ff,
                                f.clusters_zero,
                                f.survival_percent()
                            ));
                        }
                        for (n, err) in &rep.errors {
                            say(format!("recover_err name={:?} err={}", n, err));
                        }
                    }
                    Err(err) => say(format!("recover_fail err={}", err)),
                }
            } else {
                say("no nonresident deleted file found".to_string());
            }
            0
        }
        Err(e) => {
            say(format!("scan_err {}", e));
            1
        }
    };
    if let Some(path) = out_file {
        let _ = std::fs::write(path, lines.join("\r\n") + "\r\n");
    }
    code
}

fn run_io_sample(args: &[String]) -> i32 {
    use burrowrecover::fsdetect;
    use std::time::Instant;

    let vol_path = args.get(2).cloned().unwrap_or_else(|| "D:".to_string());
    let mb: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(512);
    let out_file = args.get(4).cloned();
    let line;
    match fsdetect::open_any(&vol_path) {
        Ok((vol, fs)) => {
            let bytes = mb.saturating_mul(1024 * 1024);
            let mut buf = vec![0u8; 8 * 1024 * 1024];
            let t0 = Instant::now();
            let mut done = 0u64;
            while done < bytes {
                let n = (bytes - done).min(buf.len() as u64) as usize;
                match vol.read_at(done, &mut buf[..n]) {
                    Ok(g) if g > 0 => done += g as u64,
                    _ => break,
                }
            }
            let el = t0.elapsed().as_secs_f64();
            let gbs = (done as f64 / 1e9) / el.max(1e-9);
            line = format!(
                "io_sample fs={} bytes={} elapsed={:.2}s speed={:.2} GB/s",
                fs.name, done, el, gbs
            );
        }
        Err(e) => line = format!("io_sample_err {}", e),
    }
    println!("{}", line);
    if let Some(p) = out_file {
        let _ = std::fs::write(p, line + "
");
    }
    0
}

fn run_deep_sample(args: &[String]) -> i32 {
    use burrowrecover::carve;
    use burrowrecover::fsdetect;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    let vol_path = args.get(2).cloned().unwrap_or_else(|| "D:".to_string());
    let mb: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(512);
    let out_file = args.get(4).cloned();
    let max_mb: u64 = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(512);
    let line;
    match fsdetect::open_any(&vol_path) {
        Ok((vol, fs)) => {
            let unit = fs.unit_size.max(512);
            let bytes = mb.saturating_mul(1024 * 1024);
            let clusters = (bytes / unit).max(1);
            let runs = vec![(0u64, clusters)];
            let cancel = AtomicBool::new(false);
            let t0 = Instant::now();
            let res = carve::carve_runs(
                &vol,
                unit,
                &runs,
                max_mb.saturating_mul(1024 * 1024),
                None,
                &cancel,
                &|_| {},
            );
            let el = t0.elapsed().as_secs_f64();
            match res {
                Ok(r) => {
                    let gb = r.scanned_bytes as f64 / 1e9;
                    let gbs = gb / el.max(1e-9);
                    let total_gb = fs.volume_size as f64 / 1e9;
                    let est_min = if gbs > 0.0 { total_gb / gbs / 60.0 } else { 0.0 };
                    line = format!(
                        "deep_sample fs={} unit={} scanned={} bytes elapsed={:.2}s speed={:.2} GB/s hits={} volume={:.1} GB estimated_full_scan={:.1} min",
                        fs.name, unit, r.scanned_bytes, el, gbs, r.hits.len(), total_gb, est_min
                    );
                }
                Err(e) => line = format!("deep_sample_err {}", e),
            }
        }
        Err(e) => line = format!("deep_sample_open_err {}", e),
    }
    println!("{}", line);
    if let Some(p) = out_file {
        let _ = std::fs::write(p, line + "\r\n");
    }
    0
}

fn run_full_scan(args: &[String]) -> i32 {
    use burrowrecover::fsdetect;
    use burrowrecover::scan::{self, ScanOptions};
    use std::cell::Cell;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    type Log = std::cell::RefCell<Option<std::fs::File>>;

    fn emit(log: &Log, s: String) {
        println!("{}", s);
        if let Ok(mut g) = log.try_borrow_mut() {
            if let Some(f) = g.as_mut() {
                use std::io::Write;
                let _ = writeln!(f, "{}", s);
                let _ = f.flush();
            }
        }
    }

    let vol_path = args.get(2).cloned().unwrap_or_else(|| "D:".to_string());
    let out_file = args.get(3).cloned();
    // The log file is written and flushed line by line so progress is visible
    // while a multi-hour scan is running.
    let log: Log = std::cell::RefCell::new(
        out_file
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok()),
    );
    let (fs_name, vol_bytes) = match fsdetect::open_any(&vol_path) {
        Ok((_, fs)) => (fs.name.to_string(), fs.volume_size),
        Err(e) => {
            emit(&log, format!("full_scan_open_err {}", e));
            return 1;
        }
    };
    let cancel = AtomicBool::new(false);
    let opts = ScanOptions {
        check_bitmap: true,
        include_existing: false,
        include_ads: false,
    };
    let t0 = Instant::now();
    let last = Cell::new(Instant::now());
    let res = scan::scan_volume(&vol_path, &opts, &cancel, &|p| {
        if last.get().elapsed().as_secs() >= 30 {
            emit(
                &log,
                format!(
                    "progress stage={} done={} total={} found={}",
                    p.stage, p.done, p.total, p.found
                ),
            );
            last.set(Instant::now());
        }
    });
    let el = t0.elapsed().as_secs_f64();
    let code = match res {
        Ok(sr) => {
            let fs_entries = sr.entries.len().saturating_sub(sr.raw_listed);
            let gb = vol_bytes as f64 / 1e9;
            let gbs = gb / el.max(1e-9);
            emit(
                &log,
                format!(
                    "full_scan fs={} volume_bytes={} volume_gb={:.1} elapsed={:.1}s speed={:.2} GB/s",
                    fs_name, vol_bytes, gb, el, gbs
                ),
            );
            emit(
                &log,
                format!(
                    "records total={} scanned={}",
                    sr.total_records, sr.scanned_records
                ),
            );
            emit(
                &log,
                format!(
                    "fs_entries={} entries_total={}",
                    fs_entries,
                    sr.entries.len()
                ),
            );
            emit(
                &log,
                format!(
                    "raw_validated_free={} raw_listed={} raw_in_use_signatures={} raw_truncated={} fs_truncated={}",
                    sr.raw_found, sr.raw_listed, sr.raw_in_use, sr.raw_truncated, sr.truncated
                ),
            );
            0
        }
        Err(e) => {
            emit(&log, format!("full_scan_err {}", e));
            1
        }
    };
    code
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--probe" {
        std::process::exit(run_probe(&args));
    }
    if args.len() > 1 && args[1] == "--io-sample" {
        std::process::exit(run_io_sample(&args));
    }
    if args.len() > 1 && args[1] == "--deep-sample" {
        std::process::exit(run_deep_sample(&args));
    }
    if args.len() > 1 && args[1] == "--full-scan" {
        std::process::exit(run_full_scan(&args));
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("BurrowRecover")
        .with_inner_size([1240.0, 820.0])
        .with_min_inner_size([1040.0, 680.0])
        .with_decorations(false)
        .with_resizable(true);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "BurrowRecover",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
