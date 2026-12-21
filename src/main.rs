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

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--probe" {
        std::process::exit(run_probe(&args));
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
