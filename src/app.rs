//! BurrowRecover UI — house style (Obsidian Charcoal + Emerald Teal, custom
//! title bar, pill navigation, footer status, six-language interface).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use eframe::egui;
use egui::{
    Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Layout, Pos2,
    Rect, RichText, Sense, Stroke, Vec2,
};

use crate::carve::{self, CarveHit};
use crate::i18n::{lang_index, t, tf, Arg, LANG_LABELS, LANG_NAMES};
use crate::ntfs::BootInfo;
use crate::filetypes;
use crate::image;
use crate::partition;
use crate::preview;
use crate::recover::{self, NameConflict, RecoverOptions, RecoverProgress, RecoverReport};
use crate::salvage::{self, SalvageOptions, SalvageProgress};
use crate::scan::{self, MftEntry, ScanOptions, ScanProgress, ScanResult};
use crate::settings;
use crate::winutil::{self, DriveInfo, ShadowCopy};

// ---------------------------------------------------------------- colors (Obsidian Charcoal + Emerald Teal)
const C_APP_BG: Color32 = Color32::from_rgb(16, 19, 24);
const C_TITLE_BG: Color32 = Color32::from_rgb(12, 15, 19);
const C_NAV_BG: Color32 = Color32::from_rgb(19, 23, 29);
const C_BORDER: Color32 = Color32::from_rgb(35, 42, 52);
const C_BORDER2: Color32 = Color32::from_rgb(44, 53, 66);
const C_TEXT: Color32 = Color32::from_rgb(236, 242, 248);
const C_TEXT2: Color32 = Color32::from_rgb(148, 163, 184);
const C_TEXT3: Color32 = Color32::from_rgb(100, 116, 139);
const C_ACCENT: Color32 = Color32::from_rgb(16, 185, 129);
const C_CYAN: Color32 = Color32::from_rgb(20, 184, 166);
const C_CARD_BG: Color32 = Color32::from_rgb(24, 29, 37);
const C_CARD_BG_ON: Color32 = Color32::from_rgb(21, 37, 36);
const C_FIELD_BG: Color32 = Color32::from_rgb(30, 37, 47);
const C_FIELD_BORDER: Color32 = Color32::from_rgb(52, 63, 78);
const C_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
const C_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
const C_WHITE: Color32 = Color32::from_rgb(255, 255, 255);
const C_RED: Color32 = Color32::from_rgb(248, 113, 113);

/// Circular mascot logo embedded as raw 256x256 RGBA at compile time.
const LOGO_CIRCLE_RGBA: &[u8] = include_bytes!("../logo_circle_256.rgba");

const COL_CHECK: f32 = 26.0;
const COL_NAME: f32 = 180.0;
const COL_PATH: f32 = 230.0;
const COL_SIZE: f32 = 86.0;
const COL_DATE: f32 = 122.0;
const COL_STATE: f32 = 100.0;
const COL_REC: f32 = 56.0;

const CARVE_COL_KIND: f32 = 50.0;
const CARVE_COL_OFF: f32 = 100.0;
const CARVE_COL_SIZE: f32 = 90.0;
const CARVE_COL_NAME: f32 = 320.0;

const TITLE_H: f32 = 46.0;
const NAV_H: f32 = 50.0;
const FOOT_H: f32 = 30.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Mft,
    Carve,
    Settings,
    Disk,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortKey {
    Name,
    Path,
    Size,
    Modified,
    Record,
}

enum Msg {
    ScanProg(ScanProgress),
    ScanDone(String, Result<ScanResult, String>),
    RecoverProg(RecoverProgress),
    RecoverDone(Result<RecoverReport, String>),
    CarveProg(carve::CarveProgress),
    CarveDone(String, Result<carve::CarveResult, String>),
    CarveRecoverDone(Result<RecoverReport, String>),
    SalvageProg(SalvageProgress),
    SalvageDone(Result<salvage::SalvageResult, String>),
    ImageProg(image::ImageProgress),
    ImageDone(Result<(String, image::ImageReport), String>),
    PartProg(partition::PartitionProgress),
    PartDone(String, Result<partition::PartitionScan, String>),
    PreviewDone(Result<PreviewLoaded, String>),
}

struct PreviewLoaded {
    title: String,
    pv: preview::PreviewData,
    decoded: Option<(usize, usize, Vec<u8>)>,
    image_err: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreviewMode {
    Hex,
    Text,
}

struct PreviewState {
    title: String,
    data: Vec<u8>,
    total_size: u64,
    truncated: bool,
    clusters: (u64, u64, u64),
    cluster_size: u64,
    image: Option<egui::TextureHandle>,
    image_err: Option<String>,
    image_dims: (usize, usize),
    open: bool,
}

pub struct App {
    lang: usize,
    tab: Tab,
    logo_texture: Option<egui::TextureHandle>,

    is_admin: bool,
    drives: Vec<DriveInfo>,
    physical_drives: Vec<winutil::PhysicalDriveInfo>,
    shadows: Vec<ShadowCopy>,
    volume_path: String,
    scanned_volume_path: String,
    include_existing: bool,

    tx: Sender<Msg>,
    rx: Receiver<Msg>,

    status_text: String,
    prog_text: String,
    prog_frac: f32,

    // ---- MFT scan
    scanning: bool,
    scan_cancel: Arc<AtomicBool>,
    entries: Vec<MftEntry>,
    checked: Vec<bool>,
    filter: String,
    visible: Vec<usize>,
    sort_key: SortKey,
    sort_asc: bool,
    detail: Option<usize>,
    total_records: u64,
    scanned_records: u64,
    boot: Option<BootInfo>,
    scan_error: Option<String>,

    // ---- recovery (shared by MFT and carve tabs)
    out_dir: String,
    preserve_tree: bool,
    recovering: bool,
    recover_cancel: Arc<AtomicBool>,

    // ---- carving
    carving: bool,
    carve_cancel: Arc<AtomicBool>,
    carve_free_only: bool,
    carve_max_mb: u64,
    carve_hits: Vec<CarveHit>,
    carve_checked: Vec<bool>,
    carve_scanned: u64,
    carve_volume_path: String,

    // ---- live fragment salvage
    salvaging: bool,
    salvage_cancel: Arc<AtomicBool>,
    salvage_needle: String,
    salvage_passes: u32,
    salvage_before_kb: u64,
    salvage_after_kb: u64,
    salvage_utf16: bool,
    salvage_saved: usize,
    salvage_saved_bytes: u64,
    salvage_hits: usize,

    // ---- recovery policy (Settings)
    rc_conflict: NameConflict,
    rc_skip_bad: bool,
    rc_bad_fill: u8,

    // ---- preview / hex viewer
    preview: Option<PreviewState>,
    preview_mode: PreviewMode,
    preview_loading: bool,
    pending_preview_image: Option<(usize, usize, Vec<u8>)>,

    // ---- custom file types
    custom_types_count: usize,

    // ---- disk tools (image creation / partition scan)
    imaging: bool,
    image_cancel: Arc<AtomicBool>,
    image_out: String,
    part_scanning: bool,
    part_cancel: Arc<AtomicBool>,
    part_hits: Vec<partition::PartitionHit>,
    part_total: u64,
    part_scanned: u64,
    part_selected: Option<usize>,
    part_volume_path: String,

    log_lines: Vec<String>,
}

fn put_button(
    ui: &mut egui::Ui,
    rect: Rect,
    text: &str,
    bg: Color32,
    fg: Color32,
    size: f32,
    radius: u8,
) -> egui::Response {
    let b = egui::Button::new(RichText::new(text).size(size).color(fg))
        .fill(bg)
        .corner_radius(CornerRadius::same(radius))
        .stroke(Stroke::NONE)
        .min_size(rect.size());
    ui.put(rect, b)
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        ("segoeui", "C:\\Windows\\Fonts\\segoeui.ttf"),
        ("meiryo", "C:\\Windows\\Fonts\\meiryo.ttc"),
        ("msyh", "C:\\Windows\\Fonts\\msyh.ttc"),
        ("yugoth", "C:\\Windows\\Fonts\\YuGothM.ttc"),
    ];
    let mut order: Vec<String> = Vec::new();
    for (name, path) in candidates.iter() {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.to_string(), Arc::new(FontData::from_owned(bytes)));
            order.push(name.to_string());
        }
    }
    if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
        for n in order.iter().rev() {
            list.insert(0, n.clone());
        }
    }
    if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
        for n in order.iter().rev() {
            list.insert(0, n.clone());
        }
    }
    ctx.set_fonts(fonts);
}

fn apply_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(C_TEXT);
    v.panel_fill = C_APP_BG;
    v.window_fill = C_CARD_BG;
    v.window_stroke = Stroke::new(1.0, C_BORDER2);
    v.extreme_bg_color = C_FIELD_BG;
    v.faint_bg_color = C_CARD_BG;
    v.selection.bg_fill = C_ACCENT.linear_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, C_ACCENT);
    v.widgets.noninteractive.bg_fill = C_CARD_BG;
    v.widgets.noninteractive.weak_bg_fill = C_CARD_BG;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, C_BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, C_TEXT);
    v.widgets.inactive.bg_fill = C_FIELD_BG;
    v.widgets.inactive.weak_bg_fill = C_CARD_BG;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, C_FIELD_BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, C_TEXT);
    v.widgets.hovered.bg_fill = C_CARD_BG_ON;
    v.widgets.hovered.weak_bg_fill = C_CARD_BG_ON;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, C_ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, C_TEXT);
    v.widgets.active.bg_fill = C_ACCENT.linear_multiply(0.35);
    v.widgets.active.weak_bg_fill = C_ACCENT.linear_multiply(0.25);
    v.widgets.active.fg_stroke = Stroke::new(1.0, C_TEXT);
    v.widgets.open.bg_fill = C_FIELD_BG;
    v.widgets.open.weak_bg_fill = C_FIELD_BG;
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = CornerRadius::same(6);
    }
    ctx.set_theme(egui::Theme::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v.clone());
    ctx.set_visuals_of(egui::Theme::Light, v.clone());
    ctx.set_visuals(v);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(10.0, 4.0);
    });
}

fn default_out_dir() -> String {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let dl = PathBuf::from(&profile).join("Downloads");
        let base = if dl.is_dir() {
            dl
        } else {
            PathBuf::from(&profile)
        };
        return base.join("recovered").to_string_lossy().to_string();
    }
    std::env::current_dir()
        .map(|d| d.join("recovered").to_string_lossy().to_string())
        .unwrap_or_else(|_| "recovered".to_string())
}

fn conflict_key(c: NameConflict) -> &'static str {
    match c {
        NameConflict::Rename => "ConflictRename",
        NameConflict::Skip => "ConflictSkip",
        NameConflict::Overwrite => "ConflictOverwrite",
        NameConflict::OverwriteOlder => "ConflictOlder",
        NameConflict::OverwriteSmaller => "ConflictSmaller",
        NameConflict::OverwriteBigger => "ConflictBigger",
    }
}

fn fmt_size(n: u64) -> String {
    const K: f64 = 1024.0;
    let v = n as f64;
    if v < K {
        format!("{} B", n)
    } else if v < K * K {
        format!("{:.1} KB", v / K)
    } else if v < K * K * K {
        format!("{:.1} MB", v / (K * K))
    } else if v < K * K * K * K {
        format!("{:.2} GB", v / (K * K * K))
    } else {
        format!("{:.2} TB", v / (K * K * K * K))
    }
}

fn filetime_to_local(ft: u64) -> String {
    if ft == 0 {
        return "-".to_string();
    }
    const EPOCH_DIFF_SECS: i128 = 11_644_473_600;
    let ticks = ft as i128;
    let secs = ticks / 10_000_000 - EPOCH_DIFF_SECS;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    if let Ok(secs64) = i64::try_from(secs) {
        if let Some(dt) = chrono::DateTime::from_timestamp(secs64, nanos) {
            return dt
                .with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string();
        }
    }
    "-".to_string()
}

fn clip_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn volume_letter(path: &str) -> Option<char> {
    let p = path.trim();
    let rest = if let Some(r) = p.strip_prefix(r"\\.\") {
        r
    } else {
        p
    };
    let b = rest.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

fn out_dir_letter(path: &str) -> Option<char> {
    let b = path.trim().as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Wildcard match supporting `*` and `?`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Case-insensitive ordering without allocating.
fn cmp_ci(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.chars().flat_map(|c| c.to_lowercase());
    let mut ib = b.chars().flat_map(|c| c.to_lowercase());
    loop {
        match (ia.next(), ib.next()) {
            (Some(x), Some(y)) => match x.cmp(&y) {
                std::cmp::Ordering::Equal => continue,
                o => return o,
            },
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
        }
    }
}

/// Case-insensitive substring test without allocating (`needle` must already
/// be lowercase).
fn contains_ci(hay: &str, needle: &[char]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut window: Vec<char> = Vec::with_capacity(needle.len());
    for c in hay.chars().flat_map(|c| c.to_lowercase()) {
        window.push(c);
        if window.len() > needle.len() {
            window.remove(0);
        }
        if window.len() == needle.len() && window[..] == *needle {
            return true;
        }
    }
    false
}

fn filter_matches(e: &crate::scan::MftEntry, f: &str) -> bool {
    if f.is_empty() {
        return true;
    }
    if f.contains('*') || f.contains('?') {
        let name = e.name.to_lowercase();
        let path = e.full_path.to_lowercase();
        for mask in f.split(';') {
            let m = mask.trim();
            if m.is_empty() {
                continue;
            }
            if glob_match(m, &name) || glob_match(m, &path) {
                return true;
            }
        }
        false
    } else {
        let needle: Vec<char> = f.chars().collect();
        contains_ci(&e.name, &needle) || contains_ci(&e.full_path, &needle)
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);
        let logo_img = egui::ColorImage::from_rgba_unmultiplied([256, 256], LOGO_CIRCLE_RGBA);
        let logo_texture = Some(cc.egui_ctx.load_texture(
            "burrowrecover_mascot",
            logo_img,
            egui::TextureOptions::LINEAR,
        ));

        let cfg = settings::load();
        let lang = cfg.get("Language").map(|s| lang_index(s)).unwrap_or(0);
        crate::i18n::set_lang(lang);
        let is_admin = winutil::is_admin();
        let drives = winutil::enumerate_fixed_drives();
        let physical_drives = if is_admin {
            winutil::enumerate_physical_drives()
        } else {
            Vec::new()
        };
        let shadows = if is_admin {
            winutil::list_shadow_copies()
        } else {
            Vec::new()
        };
        let volume_path = drives
            .first()
            .map(|d| format!(r"\\.\{}", d.letter))
            .unwrap_or_default();
        let include_existing = cfg
            .get("IncludeExisting")
            .map(|s| s.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let out_dir = cfg
            .get("OutDir")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_out_dir);
        let preserve_tree = cfg
            .get("PreserveTree")
            .map(|s| !s.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let carve_free_only = cfg
            .get("CarveFreeOnly")
            .map(|s| !s.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let carve_max_mb = cfg
            .get("CarveMaxMB")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(512);
        let salvage_needle = cfg.get("SalvageNeedle").cloned().unwrap_or_default();
        let salvage_passes = cfg
            .get("SalvagePasses")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(3);
        let salvage_before_kb = cfg
            .get("SalvageBeforeKB")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(512);
        let salvage_after_kb = cfg
            .get("SalvageAfterKB")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(4096);
        let salvage_utf16 = cfg
            .get("SalvageUtf16")
            .map(|s| !s.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let rc_conflict = NameConflict::from_key(
            cfg.get("NameConflict").map(|s| s.as_str()).unwrap_or("rename"),
        );
        let rc_skip_bad = cfg
            .get("SkipBadFiles")
            .map(|s| s.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let rc_bad_fill = match cfg.get("BadFill").map(|s| s.to_ascii_uppercase()).as_deref() {
            Some("FF") => 0xFFu8,
            _ => 0x00u8,
        };
        let image_out = cfg.get("ImageOut").cloned().unwrap_or_else(|| {
            let mut p = PathBuf::from(&out_dir);
            p.push("volume.img");
            p.to_string_lossy().to_string()
        });

        let (tx, rx) = channel();
        let mut app = App {
            lang,
            tab: Tab::Mft,
            logo_texture,
            is_admin,
            drives,
            physical_drives,
            shadows,
            volume_path: volume_path.clone(),
            scanned_volume_path: volume_path,
            include_existing,
            tx,
            rx,
            status_text: String::new(),
            prog_text: String::new(),
            prog_frac: 0.0,
            scanning: false,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            entries: Vec::new(),
            checked: Vec::new(),
            filter: String::new(),
            visible: Vec::new(),
            sort_key: SortKey::Size,
            sort_asc: false,
            detail: None,
            total_records: 0,
            scanned_records: 0,
            boot: None,
            scan_error: None,
            out_dir,
            preserve_tree,
            recovering: false,
            recover_cancel: Arc::new(AtomicBool::new(false)),
            carving: false,
            carve_cancel: Arc::new(AtomicBool::new(false)),
            carve_free_only,
            carve_max_mb,
            carve_hits: Vec::new(),
            carve_checked: Vec::new(),
            carve_scanned: 0,
            carve_volume_path: String::new(),
            salvaging: false,
            salvage_cancel: Arc::new(AtomicBool::new(false)),
            salvage_needle,
            salvage_passes,
            salvage_before_kb,
            salvage_after_kb,
            salvage_utf16,
            salvage_saved: 0,
            salvage_saved_bytes: 0,
            salvage_hits: 0,
            rc_conflict,
            rc_skip_bad,
            rc_bad_fill,
            preview: None,
            preview_mode: PreviewMode::Hex,
            preview_loading: false,
            pending_preview_image: None,
            custom_types_count: 0,
            imaging: false,
            image_cancel: Arc::new(AtomicBool::new(false)),
            image_out,
            part_scanning: false,
            part_cancel: Arc::new(AtomicBool::new(false)),
            part_hits: Vec::new(),
            part_total: 0,
            part_scanned: 0,
            part_selected: None,
            part_volume_path: String::new(),
            log_lines: Vec::new(),
        };
        app.status_text = t(app.lang, "FooterReady").to_string();
        let admin_word = t(app.lang, if is_admin { "AdminYes" } else { "AdminNo" });
        app.log(tf(
            app.lang,
            "LogStartup",
            &[
                Arg::from(admin_word),
                Arg::from(app.drives.len()),
                Arg::from(app.shadows.len()),
            ],
        ));
        if !is_admin {
            app.log(t(app.lang, "LogStartupNoAdmin"));
        }
        let (ct_n, ct_errs) = filetypes::load_custom_types();
        app.custom_types_count = ct_n;
        if ct_n > 0 {
            app.log(tf(app.lang, "LogCustomTypes", &[Arg::from(ct_n)]));
        }
        for e in ct_errs.iter().take(5) {
            app.log(tf(app.lang, "LogCustomTypeErr", &[Arg::from(e.as_str())]));
        }
        app
    }

    fn save_settings(&self) {
        let lines = vec![
            format!("Language={}", LANG_NAMES[self.lang]),
            format!("OutDir={}", self.out_dir),
            format!("PreserveTree={}", self.preserve_tree),
            format!("CarveFreeOnly={}", self.carve_free_only),
            format!("CarveMaxMB={}", self.carve_max_mb),
            format!("SalvageNeedle={}", self.salvage_needle),
            format!("SalvagePasses={}", self.salvage_passes),
            format!("SalvageBeforeKB={}", self.salvage_before_kb),
            format!("SalvageAfterKB={}", self.salvage_after_kb),
            format!("SalvageUtf16={}", self.salvage_utf16),
            format!("NameConflict={}", self.rc_conflict.key()),
            format!("SkipBadFiles={}", self.rc_skip_bad),
            format!("BadFill={}", if self.rc_bad_fill == 0xFF { "FF" } else { "00" }),
            format!("ImageOut={}", self.image_out),
            format!("IncludeExisting={}", self.include_existing),
        ];
        settings::save(&lines);
    }

    fn log(&mut self, msg: impl Into<String>) {
        let line = format!(
            "{} {}",
            chrono::Local::now().format("%H:%M:%S"),
            msg.into()
        );
        self.log_lines.push(line);
        if self.log_lines.len() > 500 {
            let drop_n = self.log_lines.len() - 500;
            self.log_lines.drain(0..drop_n);
        }
    }

    fn busy(&self) -> bool {
        self.scanning
            || self.carving
            || self.recovering
            || self.salvaging
            || self.imaging
            || self.part_scanning
    }

    fn source_items(&self) -> Vec<(String, String)> {
        let mut items: Vec<(String, String)> = Vec::new();
        let no_label = t(self.lang, "NoLabel");
        for d in &self.drives {
            let label = if d.label.is_empty() {
                no_label
            } else {
                d.label.as_str()
            };
            let fs = if d.fs.is_empty() { "?" } else { d.fs.as_str() };
            let tag = if d.removable { "[USB] " } else { "" };
            let size_info = if d.total > 0 {
                if d.fs == "RAW" {
                    fmt_size(d.total)
                } else {
                    format!(
                        "{} / {}",
                        fmt_size(d.total.saturating_sub(d.free)),
                        fmt_size(d.total)
                    )
                }
            } else {
                "?".to_string()
            };
            items.push((
                format!("{}{}  {}  [{}]  {}", tag, d.letter, label, fs, size_info),
                format!(r"\\.\{}", d.letter),
            ));
        }
        for pd in &self.physical_drives {
            items.push((
                format!("[Disk] PhysicalDrive{}  [{}]", pd.index, fmt_size(pd.size)),
                pd.device.clone(),
            ));
        }
        for s in &self.shadows {
            items.push((
                format!(
                    "[VSS] ShadowCopy{}  ({})",
                    s.id,
                    if s.source.is_empty() {
                        "?"
                    } else {
                        s.source.as_str()
                    }
                ),
                s.device.clone(),
            ));
        }
        items
    }

    fn refresh_sources(&mut self) {
        self.drives = winutil::enumerate_fixed_drives();
        self.physical_drives = if self.is_admin {
            winutil::enumerate_physical_drives()
        } else {
            Vec::new()
        };
        self.shadows = if self.is_admin {
            winutil::list_shadow_copies()
        } else {
            Vec::new()
        };
        let msg = tf(
            self.lang,
            "LogSourcesUpdated",
            &[Arg::from(self.drives.len()), Arg::from(self.shadows.len())],
        );
        self.log(msg);
    }

    fn rebuild_visible(&mut self) {
        let f = self.filter.trim().to_lowercase();
        let mut v: Vec<usize> = (0..self.entries.len())
            .filter(|&i| filter_matches(&self.entries[i], &f))
            .collect();
        let key = self.sort_key;
        let asc = self.sort_asc;
        v.sort_by(|&a, &b| {
            let ea = &self.entries[a];
            let eb = &self.entries[b];
            let ord = match key {
                SortKey::Name => cmp_ci(&ea.name, &eb.name),
                SortKey::Path => cmp_ci(&ea.full_path, &eb.full_path),
                SortKey::Size => ea.size.cmp(&eb.size),
                SortKey::Modified => ea.modified.cmp(&eb.modified),
                SortKey::Record => ea.record_no.cmp(&eb.record_no),
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });
        self.visible = v;
    }

    fn start_scan(&mut self) {
        if self.busy() {
            return;
        }
        if self.volume_path.trim().is_empty() {
            self.log(t(self.lang, "LogNoTarget"));
            return;
        }
        self.save_settings();
        self.scanning = true;
        self.scan_error = None;
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgScanStart").to_string();
        self.status_text = self.prog_text.clone();
        self.scan_cancel = Arc::new(AtomicBool::new(false));
        let path = self.volume_path.clone();
        let opts = ScanOptions {
            check_bitmap: true,
            include_existing: self.include_existing,
        };
        let cancel = self.scan_cancel.clone();
        let tx = self.tx.clone();
        let msg = tf(self.lang, "LogScanStart", &[Arg::from(path.as_str())]);
        self.log(msg);
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: ScanProgress| {
                let _ = tx2.send(Msg::ScanProg(p));
            };
            let res = scan::scan_volume(&path, &opts, &cancel, &progress);
            let _ = tx.send(Msg::ScanDone(path, res));
        });
    }

    fn count_checked_entries(&self) -> usize {
        self.entries
            .iter()
            .enumerate()
            .filter(|(i, e)| {
                self.checked.get(*i).copied().unwrap_or(false)
                    && !e.is_dir
                    && (e.resident || !e.runs.is_empty() || e.byte_start.is_some())
            })
            .count()
    }

    fn start_recover_entries(&mut self) {
        if self.busy() {
            return;
        }
        let list: Vec<MftEntry> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(i, e)| {
                self.checked.get(*i).copied().unwrap_or(false)
                    && !e.is_dir
                    && (e.resident || !e.runs.is_empty() || e.byte_start.is_some())
            })
            .map(|(_, e)| e.clone())
            .collect();
        if list.is_empty() {
            self.log(t(self.lang, "LogNoSelection"));
            return;
        }
        if self.out_dir.trim().is_empty() {
            self.log(t(self.lang, "LogNoOutDir"));
            return;
        }
        let out = PathBuf::from(self.out_dir.trim());
        self.save_settings();
        self.recovering = true;
        self.recover_cancel = Arc::new(AtomicBool::new(false));
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgRecoverStart").to_string();
        self.status_text = self.prog_text.clone();
        let path = if !self.scanned_volume_path.trim().is_empty() {
            self.scanned_volume_path.clone()
        } else {
            self.volume_path.clone()
        };
        let cancel = self.recover_cancel.clone();
        let tx = self.tx.clone();
        let preserve_tree = self.preserve_tree;
        let opts = RecoverOptions {
            conflict: self.rc_conflict,
            skip_bad: self.rc_skip_bad,
            bad_fill: self.rc_bad_fill,
        };
        let msg = tf(
            self.lang,
            "LogRecoverStart",
            &[Arg::from(list.len()), Arg::from(out.display().to_string().as_str())],
        );
        self.log(msg);
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: RecoverProgress| {
                let _ = tx2.send(Msg::RecoverProg(p));
            };
            let res = recover::recover_entries(&path, &list, &out, preserve_tree, &opts, &cancel, &progress);
            let _ = tx.send(Msg::RecoverDone(res));
        });
    }

    fn start_carve(&mut self) {
        if self.busy() {
            return;
        }
        if self.volume_path.trim().is_empty() {
            self.log(t(self.lang, "LogNoTarget"));
            return;
        }
        self.save_settings();
        self.carving = true;
        self.carve_cancel = Arc::new(AtomicBool::new(false));
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgCarveStart").to_string();
        self.status_text = self.prog_text.clone();
        let path = self.volume_path.clone();
        let free_only = self.carve_free_only;
        let max_size = self.carve_max_mb.saturating_mul(1024 * 1024);
        let cancel = self.carve_cancel.clone();
        let tx = self.tx.clone();
        let msg = tf(
            self.lang,
            "LogCarveStart",
            &[
                Arg::from(path.as_str()),
                Arg::from(if free_only { "true" } else { "false" }),
                Arg::from(self.carve_max_mb),
            ],
        );
        self.log(msg);
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: carve::CarveProgress| {
                let _ = tx2.send(Msg::CarveProg(p));
            };
            let res = carve::carve_volume(&path, free_only, max_size, &cancel, &progress);
            let _ = tx.send(Msg::CarveDone(path, res));
        });
    }

    fn count_checked_carve(&self) -> usize {
        self.carve_checked.iter().filter(|c| **c).count()
    }

    fn start_carve_recover(&mut self) {
        if self.busy() {
            return;
        }
        let hits: Vec<CarveHit> = self
            .carve_hits
            .iter()
            .enumerate()
            .filter(|(i, _)| self.carve_checked.get(*i).copied().unwrap_or(false))
            .map(|(_, h)| h.clone())
            .collect();
        if hits.is_empty() {
            self.log(t(self.lang, "LogNoCarveSelection"));
            return;
        }
        if self.out_dir.trim().is_empty() {
            self.log(t(self.lang, "LogNoOutDir"));
            return;
        }
        let out = PathBuf::from(self.out_dir.trim());
        self.recovering = true;
        self.recover_cancel = Arc::new(AtomicBool::new(false));
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgCarveRecoverStart").to_string();
        self.status_text = self.prog_text.clone();
        let path = if !self.carve_volume_path.trim().is_empty() {
            self.carve_volume_path.clone()
        } else {
            self.volume_path.clone()
        };
        let cancel = self.recover_cancel.clone();
        let tx = self.tx.clone();
        let opts = RecoverOptions {
            conflict: self.rc_conflict,
            skip_bad: self.rc_skip_bad,
            bad_fill: self.rc_bad_fill,
        };
        let msg = tf(
            self.lang,
            "LogCarveRecoverStart",
            &[Arg::from(hits.len()), Arg::from(out.display().to_string().as_str())],
        );
        self.log(msg);
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: RecoverProgress| {
                let _ = tx2.send(Msg::RecoverProg(p));
            };
            let res = carve::recover_hits(&path, &hits, &out, &opts, &cancel, &progress);
            let _ = tx.send(Msg::CarveRecoverDone(res));
        });
    }

    fn start_salvage(&mut self) {
        if self.busy() {
            return;
        }
        let needle = self.salvage_needle.trim().to_string();
        if needle.is_empty() {
            self.log(t(self.lang, "LogNeedleEmpty"));
            return;
        }
        if self.volume_path.trim().is_empty() {
            self.log(t(self.lang, "LogNoTarget"));
            return;
        }
        if self.out_dir.trim().is_empty() {
            self.log(t(self.lang, "LogNoOutDir"));
            return;
        }
        let out = PathBuf::from(self.out_dir.trim());
        self.save_settings();
        self.salvaging = true;
        self.salvage_cancel = Arc::new(AtomicBool::new(false));
        self.salvage_saved = 0;
        self.salvage_saved_bytes = 0;
        self.salvage_hits = 0;
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgSalvageStart").to_string();
        self.status_text = self.prog_text.clone();
        let opts = SalvageOptions {
            needle: needle.clone(),
            passes: self.salvage_passes.max(1),
            back_bytes: self.salvage_before_kb.saturating_mul(1024),
            forward_bytes: self.salvage_after_kb.saturating_mul(1024),
            free_only: self.carve_free_only,
            search_utf16: self.salvage_utf16,
        };
        let path = self.volume_path.clone();
        let cancel = self.salvage_cancel.clone();
        let tx = self.tx.clone();
        let msg = tf(
            self.lang,
            "LogSalvageStart",
            &[
                Arg::from(needle.as_str()),
                Arg::from(opts.passes),
                Arg::from(self.salvage_before_kb),
                Arg::from(self.salvage_after_kb),
            ],
        );
        self.log(msg);
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: SalvageProgress| {
                let _ = tx2.send(Msg::SalvageProg(p));
            };
            let res = salvage::salvage_volume(&path, &opts, &out, &cancel, &progress);
            let _ = tx.send(Msg::SalvageDone(res));
        });
    }

    fn log_report(&mut self, rep: &RecoverReport, label_key: &'static str) {
        let lang = self.lang;
        let mut total_bytes: u64 = 0;
        for (i, f) in rep.files.iter().enumerate() {
            total_bytes += f.size;
            if i < 40 {
                if f.resident {
                    self.log(tf(
                        lang,
                        "LogRecoveredResident",
                        &[
                            Arg::from(f.path.as_str()),
                            Arg::from(f.size),
                        ],
                    ));
                } else if f.clusters_total > 0 {
                    self.log(tf(
                        lang,
                        "LogRecoveredCluster",
                        &[
                            Arg::from(f.path.as_str()),
                            Arg::from(f.size),
                            Arg::from(format!("{:.1}", f.survival_percent())),
                            Arg::from(f.clusters_data),
                            Arg::from(f.clusters_ff),
                            Arg::from(f.clusters_zero),
                        ],
                    ));
                } else {
                    self.log(tf(
                        lang,
                        "LogRecoveredPlain",
                        &[Arg::from(f.path.as_str()), Arg::from(f.size)],
                    ));
                }
                if f.alt_reads > 0 {
                    let ap = f.alt_path.clone().unwrap_or_default();
                    self.log(tf(
                        lang,
                        "LogAltRead",
                        &[
                            Arg::from(f.path.as_str()),
                            Arg::from(ap.as_str()),
                            Arg::from(f.alt_reads),
                        ],
                    ));
                }
                if f.bad_chunks > 0 {
                    self.log(tf(
                        lang,
                        "LogBadChunks",
                        &[Arg::from(f.path.as_str()), Arg::from(f.bad_chunks)],
                    ));
                }
            }
        }
        if rep.files.len() > 40 {
            self.log(tf(
                lang,
                "LogOmitted",
                &[Arg::from(rep.files.len() - 40)],
            ));
        }
        for (n, e) in &rep.errors {
            self.log(tf(
                lang,
                "LogRecoverErr",
                &[Arg::from(n.as_str()), Arg::from(e.as_str())],
            ));
        }
        let label = t(lang, label_key);
        self.log(tf(
            lang,
            "LogRecoverDone",
            &[
                Arg::from(label),
                Arg::from(rep.files.len()),
                Arg::from(total_bytes),
                Arg::from(rep.errors.len()),
            ],
        ));
        if rep.skipped > 0 {
            self.log(tf(lang, "LogRecoverSkipped", &[Arg::from(rep.skipped)]));
        }
        if rep.skipped_bad > 0 {
            self.log(tf(lang, "LogRecoverSkippedBad", &[Arg::from(rep.skipped_bad)]));
        }
        let erased = rep
            .files
            .iter()
            .filter(|f| !f.resident && f.clusters_total > 0 && f.clusters_data == 0)
            .count();
        if erased > 0 {
            self.log(tf(lang, "LogErasedNote", &[Arg::from(erased)]));
        }
        self.status_text = t(lang, "FooterReady").to_string();
    }

    fn start_image(&mut self) {
        if self.busy() {
            return;
        }
        let out = self.image_out.trim().to_string();
        if out.is_empty() {
            self.log(t(self.lang, "LogImageNoPath").to_string());
            return;
        }
        if self.volume_path.trim().is_empty() {
            self.log(t(self.lang, "LogNoTarget").to_string());
            return;
        }
        let path = self.volume_path.clone();
        self.imaging = true;
        self.image_cancel = Arc::new(AtomicBool::new(false));
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgImageStart").to_string();
        self.status_text = self.prog_text.clone();
        self.save_settings();
        let cancel = self.image_cancel.clone();
        let tx = self.tx.clone();
        self.log(tf(
            self.lang,
            "LogImageStart",
            &[Arg::from(path.as_str()), Arg::from(out.as_str())],
        ));
        let out_path = PathBuf::from(&out);
        let bad_fill = self.rc_bad_fill;
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: image::ImageProgress| {
                let _ = tx2.send(Msg::ImageProg(p));
            };
            let res = image::create_image(&path, &out_path, None, bad_fill, &cancel, &progress)
                .map(|r| (out_path.to_string_lossy().to_string(), r));
            let _ = tx.send(Msg::ImageDone(res));
        });
    }

    fn start_partition_scan(&mut self) {
        if self.busy() {
            return;
        }
        if self.volume_path.trim().is_empty() {
            self.log(t(self.lang, "LogNoTarget").to_string());
            return;
        }
        let path = self.volume_path.clone();
        self.part_scanning = true;
        self.part_cancel = Arc::new(AtomicBool::new(false));
        self.part_hits.clear();
        self.part_selected = None;
        self.part_scanned = 0;
        self.prog_frac = 0.0;
        self.prog_text = t(self.lang, "ProgPartStart").to_string();
        self.status_text = self.prog_text.clone();
        self.log(tf(self.lang, "LogPartStart", &[Arg::from(path.as_str())]));
        let cancel = self.part_cancel.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let tx2 = tx.clone();
            let progress = move |p: partition::PartitionProgress| {
                let _ = tx2.send(Msg::PartProg(p));
            };
            let res = partition::scan_partitions(&path, &cancel, &progress);
            let _ = tx.send(Msg::PartDone(path, res));
        });
    }

    fn open_preview(&mut self, _ctx: &egui::Context) {
        let Some(idx) = self.detail else { return };
        let Some(e) = self.entries.get(idx).cloned() else { return };
        if e.is_dir {
            return;
        }
        let path = if !self.scanned_volume_path.trim().is_empty() {
            self.scanned_volume_path.clone()
        } else {
            self.volume_path.clone()
        };
        self.spawn_preview(path, e);
    }

    fn spawn_preview(&mut self, volume_path: String, e: MftEntry) {
        if self.preview_loading {
            return;
        }
        let lower = e.name.to_ascii_lowercase();
        let is_img = lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".bmp")
            || lower.ends_with(".gif");
        let title = if e.full_path.is_empty() {
            e.name.clone()
        } else {
            e.full_path.clone()
        };
        self.preview_loading = true;
        self.status_text = t(self.lang, "PreviewLoading").to_string();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = preview::load_preview_entry(&volume_path, &e, is_img).map(
                |(pv, decoded, image_err)| PreviewLoaded {
                    title,
                    pv,
                    decoded,
                    image_err,
                },
            );
            let _ = tx.send(Msg::PreviewDone(res));
        });
    }

    /// Save a recovery list (record_no, size, path) for the checked entries,
    /// or for all currently visible entries when nothing is checked.
    fn save_recovery_list(&mut self) {
        if self.entries.is_empty() {
            self.log(t(self.lang, "LogListEmpty").to_string());
            return;
        }
        let use_checked = self.checked.iter().any(|b| *b);
        let mut lines: Vec<String> = Vec::new();
        let mut n = 0usize;
        let push = |e: &MftEntry, lines: &mut Vec<String>, n: &mut usize| {
            let p = if e.full_path.is_empty() {
                e.name.clone()
            } else {
                e.full_path.clone()
            };
            lines.push(format!("{}\t{}\t{}", e.record_no, e.size, p));
            *n += 1;
        };
        if use_checked {
            for (i, e) in self.entries.iter().enumerate() {
                if self.checked.get(i).copied().unwrap_or(false) {
                    push(e, &mut lines, &mut n);
                }
            }
        } else {
            for &i in &self.visible {
                if let Some(e) = self.entries.get(i) {
                    push(e, &mut lines, &mut n);
                }
            }
        }
        if n == 0 {
            self.log(t(self.lang, "LogListEmpty").to_string());
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Text", &["txt"])
            .set_file_name("recovery_list.txt")
            .save_file()
        else {
            return;
        };
        let mut text = String::from("# BurrowRecover recovery list (record_no\tsize\tpath)\n");
        for l in &lines {
            text.push_str(l);
            text.push_str("\r\n");
        }
        match std::fs::write(&path, text) {
            Ok(()) => self.log(tf(self.lang, "LogListSaved", &[Arg::from(n)])),
            Err(e) => self.log(tf(
                self.lang,
                "LogListReadErr",
                &[Arg::from(format!("{}: {}", path.display(), e))],
            )),
        }
    }

    /// Load a recovery list and mark the matching entries.
    fn load_recovery_list(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Text", &["txt"])
            .pick_file()
        else {
            return;
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                self.log(tf(
                    self.lang,
                    "LogListReadErr",
                    &[Arg::from(format!("{}: {}", path.display(), e))],
                ));
                return;
            }
        };
        if self.checked.len() != self.entries.len() {
            self.checked = vec![false; self.entries.len()];
        }
        let mut by_rec: std::collections::HashMap<u64, usize> =
            std::collections::HashMap::with_capacity(self.entries.len());
        for (i, e) in self.entries.iter().enumerate() {
            by_rec.insert(e.record_no, i);
        }
        let mut by_path: Option<std::collections::HashMap<String, usize>> = None;
        let mut marked = 0usize;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            let hit = if parts.len() >= 3 {
                if let Ok(rec) = parts[0].trim().parse::<u64>() {
                    by_rec.get(&rec).copied()
                } else {
                    None
                }
            } else {
                None
            };
            let hit = match hit {
                Some(i) => Some(i),
                None => {
                    // Match by full path or name.
                    if by_path.is_none() {
                        let mut m = std::collections::HashMap::new();
                        for (i, e) in self.entries.iter().enumerate() {
                            if !e.full_path.is_empty() {
                                m.entry(e.full_path.to_lowercase()).or_insert(i);
                            }
                            m.entry(e.name.to_lowercase()).or_insert(i);
                        }
                        by_path = Some(m);
                    }
                    let key = if parts.len() >= 3 {
                        parts[2].trim().to_lowercase()
                    } else {
                        line.to_lowercase()
                    };
                    by_path.as_ref().and_then(|m| m.get(&key).copied())
                }
            };
            if let Some(i) = hit {
                if let Some(c) = self.checked.get_mut(i) {
                    if !*c {
                        *c = true;
                        marked += 1;
                    }
                }
            }
        }
        self.log(tf(self.lang, "LogListLoaded", &[Arg::from(marked)]));
    }

    fn handle_msg(&mut self, m: Msg) {
        let lang = self.lang;
        match m {
            Msg::ScanProg(p) => {
                let stage = t(lang, p.stage);
                if p.stage == "StageDeepScan" {
                    self.prog_text = tf(
                        lang,
                        "ProgDeepScan",
                        &[
                            Arg::from(stage),
                            Arg::from(fmt_size(p.done)),
                            Arg::from(fmt_size(p.total)),
                            Arg::from(p.found),
                        ],
                    );
                } else {
                    self.prog_text = tf(
                        lang,
                        "ProgScan",
                        &[
                            Arg::from(stage),
                            Arg::from(p.done),
                            Arg::from(p.total),
                            Arg::from(p.found),
                        ],
                    );
                }
                self.status_text = self.prog_text.clone();
                self.prog_frac = if p.total > 0 {
                    (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
            }
            Msg::ScanDone(req_path, res) => {
                self.scanning = false;
                self.prog_frac = 0.0;
                match res {
                    Ok(sr) => {
                        let ScanResult {
                            boot,
                            entries,
                            total_records,
                            scanned_records,
                            volume_path,
                            raw_found,
                            raw_listed,
                            raw_in_use,
                            raw_truncated,
                            raw_bad_chunks,
                            truncated,
                        } = sr;
                        let resident =
                            entries.iter().filter(|e| e.resident && !e.is_dir).count();
                        let fs_entries = entries.len().saturating_sub(raw_listed);
                        self.log(tf(
                            lang,
                            "LogScanDone",
                            &[
                                Arg::from(volume_path.as_str()),
                                Arg::from(scanned_records),
                                Arg::from(total_records),
                                Arg::from(fs_entries),
                                Arg::from(resident),
                            ],
                        ));
                        self.log(tf(
                            lang,
                            "LogRawScan",
                            &[
                                Arg::from(raw_found),
                                Arg::from(raw_listed),
                                Arg::from(raw_in_use),
                            ],
                        ));
                        if raw_bad_chunks > 0 {
                            self.log(tf(lang, "LogRawBadChunks", &[Arg::from(raw_bad_chunks)]));
                        }
                        if raw_truncated {
                            self.log(tf(
                                lang,
                                "LogRawTruncated",
                                &[Arg::from(crate::carve::MAX_CARVE_HITS), Arg::from(raw_found)],
                            ));
                        }
                        if truncated {
                            self.log(t(lang, "LogFsTruncated"));
                        }
                        self.scanned_volume_path = req_path;
                        self.entries = entries;
                        self.checked = vec![false; self.entries.len()];
                        self.total_records = total_records;
                        self.scanned_records = scanned_records;
                        self.boot = Some(boot);
                        self.detail = None;
                        self.scan_error = None;
                        self.rebuild_visible();
                    }
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogScanCancel"));
                        } else {
                            self.scan_error = Some(e.clone());
                            self.log(tf(lang, "LogScanFailed", &[Arg::from(e.as_str())]));
                        }
                    }
                }
                self.status_text = t(lang, "FooterReady").to_string();
            }
            Msg::RecoverProg(p) => {
                self.prog_text = tf(
                    lang,
                    "ProgRecover",
                    &[
                        Arg::from(p.done),
                        Arg::from(p.total),
                        Arg::from(p.current.as_str()),
                    ],
                );
                self.status_text = self.prog_text.clone();
                self.prog_frac = if p.total > 0 {
                    (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
            }
            Msg::RecoverDone(res) => {
                self.recovering = false;
                self.prog_frac = 0.0;
                match res {
                    Ok(rep) => self.log_report(&rep, "LabelRecover"),
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogRecoverCancel"));
                        } else {
                            self.log(tf(lang, "LogRecoverFailed", &[Arg::from(e.as_str())]));
                        }
                        self.status_text = t(lang, "FooterReady").to_string();
                    }
                }
            }
            Msg::CarveProg(p) => {
                self.prog_text = tf(
                    lang,
                    "ProgCarve",
                    &[
                        Arg::from(fmt_size(p.done)),
                        Arg::from(fmt_size(p.total)),
                        Arg::from(p.found),
                    ],
                );
                self.status_text = self.prog_text.clone();
                self.prog_frac = if p.total > 0 {
                    (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
            }
            Msg::CarveDone(req_path, res) => {
                self.carving = false;
                self.prog_frac = 0.0;
                match res {
                    Ok(cr) => {
                        self.carve_volume_path = req_path;
                        self.carve_scanned = cr.scanned_bytes;
                        self.log(tf(
                            lang,
                            "LogCarveDone",
                            &[Arg::from(cr.scanned_bytes), Arg::from(cr.hits.len())],
                        ));
                        if cr.hits.is_empty() {
                            self.log(t(lang, "LogCarveNoHit"));
                        }
                        self.carve_hits = cr.hits;
                        self.carve_checked = vec![false; self.carve_hits.len()];
                    }
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogCarveCancel"));
                        } else {
                            self.log(tf(lang, "LogCarveFailed", &[Arg::from(e.as_str())]));
                        }
                    }
                }
                self.status_text = t(lang, "FooterReady").to_string();
            }
            Msg::CarveRecoverDone(res) => {
                self.recovering = false;
                self.prog_frac = 0.0;
                match res {
                    Ok(rep) => self.log_report(&rep, "LabelCarveRecover"),
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogCarveRecoverCancel"));
                        } else {
                            self.log(tf(
                                lang,
                                "LogCarveRecoverFailed",
                                &[Arg::from(e.as_str())],
                            ));
                        }
                        self.status_text = t(lang, "FooterReady").to_string();
                    }
                }
            }
            Msg::SalvageProg(p) => {
                self.prog_text = tf(
                    lang,
                    "ProgSalvage",
                    &[
                        Arg::from(p.pass),
                        Arg::from(p.passes),
                        Arg::from(fmt_size(p.scanned)),
                        Arg::from(fmt_size(p.total)),
                        Arg::from(p.hits),
                        Arg::from(p.saved),
                    ],
                );
                self.status_text = self.prog_text.clone();
                self.salvage_hits = p.hits;
                self.salvage_saved = p.saved;
                if let Some(item) = p.saved_item {
                    self.salvage_saved_bytes += item.saved_bytes;
                    let off = format!("{:#X}", item.hit_offset);
                    self.log(tf(
                        lang,
                        "LogSalvageHit",
                        &[
                            Arg::from(item.file.as_str()),
                            Arg::from(off.as_str()),
                            Arg::from(item.saved_bytes),
                        ],
                    ));
                }
                self.prog_frac = if p.total > 0 {
                    (p.scanned as f32 / p.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
            }
            Msg::SalvageDone(res) => {
                self.salvaging = false;
                self.prog_frac = 0.0;
                match res {
                    Ok(sr) => {
                        self.salvage_saved = sr.saved.len();
                        let total: u64 = sr.saved.iter().map(|s| s.saved_bytes).sum();
                        self.salvage_saved_bytes = total;
                        self.salvage_hits = sr.hits;
                        self.log(tf(
                            lang,
                            "LogSalvageDone",
                            &[Arg::from(sr.saved.len()), Arg::from(total)],
                        ));
                        if sr.skipped > 0 {
                            self.log(tf(
                                lang,
                                "LogSalvageSkipped",
                                &[
                                    Arg::from(sr.skipped),
                                    Arg::from(crate::salvage::MAX_SALVAGE_SAVED),
                                ],
                            ));
                        }
                    }
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogSalvageCancel"));
                        } else {
                            self.log(tf(lang, "LogSalvageFailed", &[Arg::from(e.as_str())]));
                        }
                    }
                }
                self.status_text = t(lang, "FooterReady").to_string();
            }
            Msg::ImageProg(p) => {
                self.prog_frac = if p.total > 0 {
                    (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                self.prog_text = tf(
                    lang,
                    "ProgImage",
                    &[Arg::from(fmt_size(p.done)), Arg::from(fmt_size(p.total))],
                );
                self.status_text = self.prog_text.clone();
            }
            Msg::ImageDone(res) => {
                self.imaging = false;
                self.prog_frac = 0.0;
                match res {
                    Ok((path, rep)) => {
                        self.log(tf(
                            lang,
                            "LogImageDone",
                            &[
                                Arg::from(path.as_str()),
                                Arg::from(rep.bytes),
                                Arg::from(format!("{:.1}", rep.elapsed_s)),
                            ],
                        ));
                        if rep.bad_chunks > 0 {
                            self.log(tf(lang, "LogImageBad", &[Arg::from(rep.bad_chunks)]));
                        }
                    }
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogImageCancel"));
                        } else {
                            self.log(tf(lang, "LogImageFailed", &[Arg::from(e.as_str())]));
                        }
                    }
                }
                self.status_text = t(lang, "FooterReady").to_string();
            }
            Msg::PartProg(p) => {
                self.prog_frac = if p.total > 0 {
                    (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                self.part_scanned = p.done;
                self.prog_text = tf(
                    lang,
                    "ProgPart",
                    &[
                        Arg::from(fmt_size(p.done)),
                        Arg::from(fmt_size(p.total)),
                        Arg::from(p.found),
                    ],
                );
                self.status_text = self.prog_text.clone();
            }
            Msg::PartDone(req_path, res) => {
                self.part_scanning = false;
                self.prog_frac = 0.0;
                match res {
                    Ok(ps) => {
                        self.part_volume_path = req_path;
                        self.part_total = ps.total;
                        self.part_scanned = ps.total;
                        self.log(tf(
                            lang,
                            "LogPartDone",
                            &[Arg::from(ps.hits.len()), Arg::from(format!("{:.1}", ps.elapsed_s))],
                        ));
                        self.part_hits = ps.hits;
                        self.part_selected = None;
                    }
                    Err(e) => {
                        if e == scan::CANCELLED {
                            self.log(t(lang, "LogPartCancel"));
                        } else {
                            self.log(tf(lang, "LogPartFailed", &[Arg::from(e.as_str())]));
                        }
                    }
                }
                self.status_text = t(lang, "FooterReady").to_string();
            }
            Msg::PreviewDone(res) => {
                self.preview_loading = false;
                self.status_text = t(lang, "FooterReady").to_string();
                match res {
                    Ok(loaded) => {
                        self.preview = Some(PreviewState {
                            title: loaded.title,
                            data: loaded.pv.bytes,
                            total_size: loaded.pv.total_size,
                            truncated: loaded.pv.truncated,
                            clusters: loaded.pv.clusters,
                            cluster_size: loaded.pv.cluster_size,
                            image: None,
                            image_err: loaded.image_err,
                            image_dims: loaded.decoded.as_ref().map(|(w, h, _)| (*w, *h)).unwrap_or((0, 0)),
                            open: true,
                        });
                        if let Some((w, h, rgba)) = loaded.decoded {
                            self.pending_preview_image = Some((w, h, rgba));
                        }
                    }
                    Err(err) => {
                        self.log(tf(lang, "LogPreviewFailed", &[Arg::from(err.as_str())]));
                    }
                }
            }
        }
    }

    fn poll_messages(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(m) => self.handle_msg(m),
                Err(_) => break,
            }
        }
    }

    // ------------------------------------------------------------- chrome

    fn title_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, rect: Rect) {
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::ZERO, C_TITLE_BG);
        p.line_segment(
            [
                Pos2::new(rect.min.x, rect.max.y),
                Pos2::new(rect.max.x, rect.max.y),
            ],
            Stroke::new(1.0, C_BORDER),
        );

        let drag_rect = Rect::from_min_max(
            Pos2::new(rect.min.x + 40.0, rect.min.y),
            Pos2::new(rect.max.x - 3.0 * 46.0 - 4.0, rect.max.y),
        );
        let drag_resp = ui.interact(
            drag_rect,
            ui.make_persistent_id("burrowrecover-titlebar"),
            Sense::click_and_drag(),
        );
        if drag_resp.drag_started() || drag_resp.dragged() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        if drag_resp.double_clicked() {
            let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
        }

        // mascot icon + title
        let logo_rect = Rect::from_center_size(
            Pos2::new(rect.min.x + 30.0, rect.center().y),
            Vec2::splat(26.0),
        );
        if let Some(tex) = &self.logo_texture {
            let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
            ui.painter().image(tex.id(), logo_rect, uv, C_WHITE);
        }
        ui.painter().circle_stroke(logo_rect.center(), 13.0, Stroke::new(1.2, C_ACCENT));
        ui.painter().text(
            Pos2::new(rect.min.x + 50.0, rect.center().y),
            Align2::LEFT_CENTER,
            t(self.lang, "AppTitle"),
            FontId::proportional(14.0),
            C_TEXT,
        );
        ui.painter().text(
            Pos2::new(rect.min.x + 152.0, rect.center().y),
            Align2::LEFT_CENTER,
            format!("v{}", env!("CARGO_PKG_VERSION")),
            FontId::proportional(11.0),
            C_TEXT3,
        );

        // window buttons
        let bw = 46.0;
        let close_rect =
            Rect::from_min_size(Pos2::new(rect.max.x - bw, rect.min.y), Vec2::new(bw, rect.height()));
        let max_rect = Rect::from_min_size(
            Pos2::new(rect.max.x - 2.0 * bw, rect.min.y),
            Vec2::new(bw, rect.height()),
        );
        let min_rect = Rect::from_min_size(
            Pos2::new(rect.max.x - 3.0 * bw, rect.min.y),
            Vec2::new(bw, rect.height()),
        );

        let close_resp = put_button(ui, close_rect, "", Color32::TRANSPARENT, C_TEXT2, 12.0, 0);
        if close_resp.hovered() {
            ui.painter()
                .rect_filled(close_rect, CornerRadius::ZERO, Color32::from_rgb(239, 68, 68));
        }
        ui.painter().text(
            close_rect.center(),
            Align2::CENTER_CENTER,
            "✕",
            FontId::proportional(12.0),
            if close_resp.hovered() { C_WHITE } else { C_TEXT2 },
        );
        let max_resp = put_button(ui, max_rect, "", Color32::TRANSPARENT, C_TEXT2, 12.0, 0);
        if max_resp.hovered() {
            ui.painter()
                .rect_filled(max_rect, CornerRadius::ZERO, C_FIELD_BG);
        }
        ui.painter().text(
            max_rect.center(),
            Align2::CENTER_CENTER,
            "□",
            FontId::proportional(12.0),
            C_TEXT2,
        );
        let min_resp = put_button(ui, min_rect, "", Color32::TRANSPARENT, C_TEXT2, 12.0, 0);
        if min_resp.hovered() {
            ui.painter()
                .rect_filled(min_rect, CornerRadius::ZERO, C_FIELD_BG);
        }
        ui.painter().text(
            min_rect.center(),
            Align2::CENTER_CENTER,
            "―",
            FontId::proportional(12.0),
            C_TEXT2,
        );

        if close_resp.clicked() {
            self.save_settings();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if min_resp.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        if max_resp.clicked() {
            let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
        }
    }

    fn nav_bar(&mut self, ui: &mut egui::Ui, rect: Rect) {
        let p = ui.painter().clone();
        p.rect_filled(rect, CornerRadius::ZERO, C_NAV_BG);
        p.line_segment(
            [
                Pos2::new(rect.min.x, rect.max.y),
                Pos2::new(rect.max.x, rect.max.y),
            ],
            Stroke::new(1.0, C_BORDER),
        );
        let labels = [
            t(self.lang, "NavMft"),
            t(self.lang, "NavCarve"),
            t(self.lang, "NavDisk"),
            t(self.lang, "NavSettings"),
        ];
        let tabs = [Tab::Mft, Tab::Carve, Tab::Disk, Tab::Settings];
        let gap = 10.0;
        let available = (rect.width() - 44.0 - gap * (labels.len() as f32 - 1.0)).max(120.0);
        let w = (available / labels.len() as f32).min(260.0);
        let mut x = rect.min.x + 22.0;
        for (i, label) in labels.iter().enumerate() {
            let r = Rect::from_min_size(
                Pos2::new(x, rect.min.y + 7.0),
                Vec2::new(w, rect.height() - 14.0),
            );
            let active = self.tab == tabs[i];
            let resp = put_button(ui, r, "", Color32::TRANSPARENT, C_TEXT, 12.0, 8);
            if active {
                p.rect_filled(r, CornerRadius::same(8), C_ACCENT.linear_multiply(0.18));
                p.rect_stroke(
                    r,
                    CornerRadius::same(8),
                    Stroke::new(1.0, C_ACCENT),
                    egui::StrokeKind::Inside,
                );
            } else if resp.hovered() {
                p.rect_filled(r, CornerRadius::same(8), C_CARD_BG);
            }
            p.text(
                r.center(),
                Align2::CENTER_CENTER,
                *label,
                FontId::proportional(if active { 12.5 } else { 12.0 }),
                if active { C_ACCENT } else { C_TEXT2 },
            );
            if resp.clicked() {
                self.tab = tabs[i];
            }
            x += w + gap;
        }
    }

    fn footer(&mut self, ui: &mut egui::Ui, rect: Rect) {
        ui.painter().rect_filled(rect, CornerRadius::ZERO, C_TITLE_BG);
        ui.painter().line_segment(
            [
                Pos2::new(rect.min.x, rect.min.y),
                Pos2::new(rect.max.x, rect.min.y),
            ],
            Stroke::new(1.0, C_BORDER),
        );
        ui.painter().text(
            Pos2::new(rect.min.x + 16.0, rect.center().y),
            Align2::LEFT_CENTER,
            &self.status_text,
            FontId::proportional(11.0),
            C_TEXT2,
        );
        let (txt, col) = if self.is_admin {
            (t(self.lang, "AdminYes"), C_GREEN)
        } else {
            (t(self.lang, "AdminNo"), C_RED)
        };
        ui.painter().text(
            Pos2::new(rect.max.x - 16.0, rect.center().y),
            Align2::RIGHT_CENTER,
            txt,
            FontId::proportional(11.0),
            col,
        );
    }

    fn handle_resize(&self, ctx: &egui::Context, rect: Rect) {
        let Some(p) = ctx.pointer_latest_pos() else {
            return;
        };
        let edge = 6.0;
        let left = (p.x - rect.min.x).abs() < edge;
        let right = (p.x - rect.max.x).abs() < edge;
        let top = (p.y - rect.min.y).abs() < edge;
        let bottom = (p.y - rect.max.y).abs() < edge;
        let dir = match (left, right, top, bottom) {
            (true, _, true, _) => Some(egui::ResizeDirection::NorthWest),
            (_, true, true, _) => Some(egui::ResizeDirection::NorthEast),
            (true, _, _, true) => Some(egui::ResizeDirection::SouthWest),
            (_, true, _, true) => Some(egui::ResizeDirection::SouthEast),
            (true, _, _, _) => Some(egui::ResizeDirection::West),
            (_, true, _, _) => Some(egui::ResizeDirection::East),
            (_, _, true, _) => Some(egui::ResizeDirection::North),
            (_, _, _, true) => Some(egui::ResizeDirection::South),
            _ => None,
        };
        if let Some(d) = dir {
            let cursor = match d {
                egui::ResizeDirection::West | egui::ResizeDirection::East => {
                    egui::CursorIcon::ResizeHorizontal
                }
                egui::ResizeDirection::North | egui::ResizeDirection::South => {
                    egui::CursorIcon::ResizeVertical
                }
                egui::ResizeDirection::NorthWest | egui::ResizeDirection::SouthEast => {
                    egui::CursorIcon::ResizeNwSe
                }
                _ => egui::CursorIcon::ResizeNeSw,
            };
            ctx.set_cursor_icon(cursor);
            if ctx.input(|i| i.pointer.primary_pressed()) {
                ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(d));
            }
        }
    }

    // ------------------------------------------------------------- MFT tab

    fn ui_mft_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.label(RichText::new(t(lang, "Target")).color(C_TEXT2));
            let sources = self.source_items();
            let cur_label = sources
                .iter()
                .find(|(_, p)| p == &self.volume_path)
                .map(|(l, _)| l.clone())
                .unwrap_or_else(|| t(lang, "CustomPath").to_string());
            egui::ComboBox::from_id_salt("source_combo")
                .width(430.0)
                .selected_text(cur_label)
                .show_ui(ui, |ui| {
                    for (label, path) in &sources {
                        let selected = &self.volume_path == path;
                        if ui.selectable_label(selected, label).clicked() {
                            self.volume_path = path.clone();
                            if path.contains("HarddiskVolumeShadowCopy") {
                                self.include_existing = true;
                            }
                        }
                    }
                });
            if ui.button(t(lang, "Refresh")).clicked() {
                self.refresh_sources();
            }
            ui.label(RichText::new(t(lang, "PathLabel")).color(C_TEXT2));
            ui.add(
                egui::TextEdit::singleline(&mut self.volume_path)
                    .desired_width(240.0)
                    .hint_text("D: / \\\\.\\D: / image.img / D:@offset+size"),
            );
        });
        if !self.is_admin {
            ui.horizontal(|ui| {
                ui.label(RichText::new(t(lang, "AdminBanner")).color(C_AMBER));
                if ui.button(t(lang, "RestartAdmin")).clicked() {
                    match winutil::relaunch_elevated() {
                        Ok(()) => self.log(t(lang, "LogElevateRequest")),
                        Err(e) => self.log(e),
                    }
                }
            });
        }
        ui.add_space(2.0);

        let idle = !self.busy();
        ui.horizontal(|ui| {
            let start = ui.add_enabled(
                idle,
                egui::Button::new(RichText::new(t(lang, "ScanStart")).color(C_WHITE))
                    .fill(C_ACCENT.linear_multiply(0.75)),
            );
            if start.clicked() {
                self.start_scan();
            }
            if ui
                .add_enabled(self.scanning, egui::Button::new(t(lang, "Stop")))
                .clicked()
            {
                self.scan_cancel.store(true, Ordering::Relaxed);
            }
            if ui
                .checkbox(&mut self.include_existing, t(lang, "IncludeExisting"))
                .changed()
            {
                self.save_settings();
            }
            ui.separator();
            ui.label(RichText::new(t(lang, "Filter")).color(C_TEXT2));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .desired_width(180.0)
                    .hint_text(t(lang, "FilterHint")),
            );
            if resp.changed() {
                self.rebuild_visible();
            }
            ui.label(
                RichText::new(tf(
                    lang,
                    "ShownCount",
                    &[Arg::from(self.visible.len()), Arg::from(self.entries.len())],
                ))
                .color(C_TEXT2),
            );
        });
        ui.horizontal(|ui| {
            if ui.button(t(lang, "SelectAllVisible")).clicked() {
                for &i in &self.visible {
                    if let Some(c) = self.checked.get_mut(i) {
                        *c = true;
                    }
                }
            }
            if ui.button(t(lang, "ClearSelection")).clicked() {
                for c in self.checked.iter_mut() {
                    *c = false;
                }
            }
            if ui
                .add_enabled(!self.entries.is_empty(), egui::Button::new(t(lang, "ListSave")))
                .clicked()
            {
                self.save_recovery_list();
            }
            if ui.button(t(lang, "ListLoad")).clicked() {
                self.load_recovery_list();
            }
            ui.separator();
            let selected = self.count_checked_entries();
            let rec_label = tf(lang, "RecoverSelected", &[Arg::from(selected)]);
            if ui
                .add_enabled(
                    idle && selected > 0,
                    egui::Button::new(RichText::new(rec_label).color(C_WHITE))
                        .fill(C_GREEN.linear_multiply(0.75)),
                )
                .clicked()
            {
                self.start_recover_entries();
            }
            if self.recovering
                && ui
                    .add_enabled(true, egui::Button::new(t(lang, "RecoverStop")))
                    .clicked()
            {
                self.recover_cancel.store(true, Ordering::Relaxed);
            }
            ui.separator();
            ui.label(RichText::new(t(lang, "OutDir")).color(C_TEXT2));
            ui.add(egui::TextEdit::singleline(&mut self.out_dir).desired_width(300.0));
            if ui.button(t(lang, "Browse")).clicked() {
                if let Some(dir) = rfd::FileDialog::new()
                    .set_directory(Path::new(self.out_dir.trim()))
                    .pick_folder()
                {
                    self.out_dir = dir.to_string_lossy().to_string();
                    self.save_settings();
                }
            }
        });
        if let (Some(v), Some(o)) = (
            volume_letter(&self.volume_path),
            out_dir_letter(&self.out_dir),
        ) {
            if v == o {
                ui.label(RichText::new(t(lang, "SameVolumeWarn")).color(C_AMBER));
            }
        }
        if let Some(err) = &self.scan_error {
            ui.label(RichText::new(format!("Error: {}", err)).color(C_RED));
        }
        if (self.scanning || self.recovering) && !self.prog_text.is_empty() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::ProgressBar::new(self.prog_frac)
                        .desired_width(360.0)
                        .show_percentage(),
                );
                ui.label(RichText::new(&self.prog_text).color(C_TEXT2));
            });
        }
        ui.add_space(2.0);

        let show_detail = self.detail.map(|i| i < self.entries.len()).unwrap_or(false);
        if show_detail {
            let avail_w = ui.available_width();
            let avail_h = ui.available_height();
            let detail_w = 330.0_f32.min((avail_w * 0.40).max(250.0));
            let table_w = (avail_w - detail_w - 10.0).max(300.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(table_w, avail_h),
                    Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        self.mft_table(ui);
                    },
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(detail_w, avail_h),
                    Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("detail_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                self.ui_detail(ui);
                            });
                    },
                );
            });
        } else {
            self.mft_table(ui);
        }
    }

    fn mft_table(&mut self, ui: &mut egui::Ui) {
        let row_h = 20.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.allocate_ui_with_layout(
                egui::vec2(COL_CHECK, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_CHECK, 18.0));
                    ui.label("");
                },
            );
            self.header_cell(ui, "ColName", SortKey::Name, COL_NAME);
            self.header_cell(ui, "ColPath", SortKey::Path, COL_PATH);
            self.header_cell(ui, "ColSize", SortKey::Size, COL_SIZE);
            self.header_cell(ui, "ColModified", SortKey::Modified, COL_DATE);
            ui.allocate_ui_with_layout(
                egui::vec2(COL_STATE, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_STATE, 18.0));
                    ui.label(RichText::new(t(self.lang, "ColCluster")).strong());
                },
            );
            self.header_cell(ui, "ColRecord", SortKey::Record, COL_REC);
        });
        ui.separator();
        let avail_h = (ui.available_height() - 2.0).max(80.0);
        let n = self.visible.len();
        egui::ScrollArea::both()
            .max_height(avail_h)
            .auto_shrink([false, false])
            .show_rows(ui, row_h, n, |ui, range| {
                for vi in range {
                    let idx = self.visible[vi];
                    self.ui_entry_row(ui, idx);
                }
            });
    }

    fn header_cell(&mut self, ui: &mut egui::Ui, key: &'static str, sort: SortKey, width: f32) {
        let suffix = if self.sort_key == sort {
            if self.sort_asc {
                " ▲"
            } else {
                " ▼"
            }
        } else {
            ""
        };
        let text = format!("{}{}", t(self.lang, key), suffix);
        ui.allocate_ui_with_layout(
            egui::vec2(width, 18.0),
            Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_size(egui::vec2(width, 18.0));
                if ui.add(egui::Button::new(text).frame(false)).clicked() {
                    if self.sort_key == sort {
                        self.sort_asc = !self.sort_asc;
                    } else {
                        self.sort_key = sort;
                        self.sort_asc = !matches!(sort, SortKey::Size | SortKey::Modified);
                    }
                    self.rebuild_visible();
                }
            },
        );
    }

    fn ui_entry_row(&mut self, ui: &mut egui::Ui, idx: usize) {
        if idx >= self.entries.len() {
            return;
        }
        let (name, path, size, modified, is_dir, resident, runs_empty, clusters_free, rec_no, raw, deleted) = {
            let e = &self.entries[idx];
            (
                e.name.clone(),
                e.full_path.clone(),
                e.size,
                e.modified,
                e.is_dir,
                e.resident,
                e.runs.is_empty(),
                e.clusters_free,
                e.record_no,
                e.byte_start.is_some(),
                e.deleted,
            )
        };
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.allocate_ui_with_layout(
                egui::vec2(COL_CHECK, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_CHECK, 18.0));
                    let mut chk = self.checked.get(idx).copied().unwrap_or(false);
                    if ui.checkbox(&mut chk, "").changed() {
                        if let Some(c) = self.checked.get_mut(idx) {
                            *c = chk;
                        }
                    }
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(COL_NAME, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_NAME, 18.0));
                    let selected = self.detail == Some(idx);
                    if ui
                        .selectable_label(selected, clip_str(&name, 22))
                        .clicked()
                    {
                        self.detail = Some(idx);
                    }
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(COL_PATH, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_PATH, 18.0));
                    ui.label(RichText::new(clip_str(&path, 30)).color(C_TEXT2));
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(COL_SIZE, 18.0),
                Layout::right_to_left(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_SIZE, 18.0));
                    if !is_dir {
                        ui.label(fmt_size(size));
                    }
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(COL_DATE, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_DATE, 18.0));
                    ui.label(RichText::new(filetime_to_local(modified)).color(C_TEXT2));
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(COL_STATE, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_STATE, 18.0));
                    let (txt, col) = if is_dir {
                        (t(lang, "StateFolder"), C_TEXT3)
                    } else if !deleted {
                        (t(lang, "StateExisting"), C_CYAN)
                    } else if raw {
                        match clusters_free {
                            Some(true) => (t(lang, "StateRawFree"), C_GREEN),
                            Some(false) => (t(lang, "StateRawUsed"), C_AMBER),
                            None => (t(lang, "StateUnknown"), C_TEXT2),
                        }
                    } else if resident {
                        (t(lang, "StateResident"), C_GREEN)
                    } else if runs_empty {
                        (t(lang, "StateNoData"), C_TEXT2)
                    } else {
                        match clusters_free {
                            Some(true) => (t(lang, "StateFree"), C_GREEN),
                            Some(false) => (t(lang, "StateReused"), C_AMBER),
                            None => (t(lang, "StateUnknown"), C_TEXT2),
                        }
                    };
                    ui.label(RichText::new(txt).color(col));
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(COL_REC, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_REC, 18.0));
                    ui.label(RichText::new(format!("{}", rec_no)).color(C_TEXT2));
                },
            );
        });
    }

    fn ui_detail(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let idx = match self.detail {
            Some(i) if i < self.entries.len() => i,
            _ => {
                self.detail = None;
                return;
            }
        };
        let e = self.entries[idx].clone();
        ui.heading(RichText::new(t(lang, "Detail")).color(C_TEXT));
        ui.separator();
        let mut chk = self.checked.get(idx).copied().unwrap_or(false);
        if ui.checkbox(&mut chk, t(lang, "DetailSelect")).changed() {
            if let Some(c) = self.checked.get_mut(idx) {
                *c = chk;
            }
        }
        if !e.is_dir && ui.button(t(lang, "PreviewOpen")).clicked() {
            self.open_preview(ui.ctx());
        }
        ui.add_space(4.0);
        egui::Grid::new("detail_grid")
            .num_columns(2)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                let row = |ui: &mut egui::Ui, k: &str, v: String| {
                    ui.label(RichText::new(k).color(C_TEXT2));
                    ui.label(RichText::new(v).color(C_TEXT));
                    ui.end_row();
                };
                row(ui, t(lang, "DetailName"), e.name.clone());
                row(ui, t(lang, "DetailPath"), e.full_path.clone());
                row(
                    ui,
                    t(lang, "DetailKind"),
                    if e.is_dir {
                        t(lang, "DetailFolder").to_string()
                    } else {
                        t(lang, "DetailFile").to_string()
                    },
                );
                if !e.is_dir {
                    row(
                        ui,
                        t(lang, "DetailSize"),
                        format!("{} ({} B)", fmt_size(e.size), e.size),
                    );
                    row(
                        ui,
                        t(lang, "DetailAlloc"),
                        format!("{} ({} B)", fmt_size(e.allocated), e.allocated),
                    );
                }
                row(
                    ui,
                    t(lang, "DetailRecord"),
                    format!("{} (seq {})", e.record_no, e.seq),
                );
                row(ui, t(lang, "DetailParent"), format!("{}", e.parent_record));
                row(
                    ui,
                    t(lang, "DetailNamespace"),
                    match e.namespace {
                        0 => "POSIX".to_string(),
                        1 => "Win32".to_string(),
                        2 => "DOS (8.3)".to_string(),
                        3 => "Win32 & DOS".to_string(),
                        _ => "Other".to_string(),
                    },
                );
                row(ui, t(lang, "DetailCreated"), filetime_to_local(e.created));
                row(ui, t(lang, "DetailModified"), filetime_to_local(e.modified));
                row(ui, t(lang, "DetailAccessed"), filetime_to_local(e.accessed));
                if !e.is_dir {
                    row(
                        ui,
                        t(lang, "DetailData"),
                        if e.resident {
                            tf(lang, "DetailResident", &[Arg::from(e.resident_data.len())])
                        } else if let Some(bs) = e.byte_start {
                            tf(
                                lang,
                                "DetailRawRange",
                                &[Arg::from(format!("{:#X}", bs)), Arg::from(e.byte_len)],
                            )
                        } else if e.runs.is_empty() {
                            t(lang, "DetailNoRuns").to_string()
                        } else {
                            tf(lang, "DetailNonResident", &[Arg::from(e.runs.len())])
                        },
                    );
                    row(
                        ui,
                        t(lang, "DetailClusters"),
                        if !e.deleted {
                            t(lang, "StateExisting").to_string()
                        } else if e.byte_start.is_some() {
                            match e.clusters_free {
                                Some(true) => t(lang, "StateRawFree").to_string(),
                                Some(false) => t(lang, "StateRawUsed").to_string(),
                                None => t(lang, "DetailUnknown").to_string(),
                            }
                        } else {
                            match e.clusters_free {
                                Some(true) => t(lang, "DetailClustersFree").to_string(),
                                Some(false) => t(lang, "DetailClustersReused").to_string(),
                                None => t(lang, "DetailUnknown").to_string(),
                            }
                        },
                    );
                    let mut fl: Vec<String> = Vec::new();
                    if e.data_compressed {
                        fl.push(t(lang, "DetailCompressed").to_string());
                    }
                    if e.data_encrypted {
                        fl.push(t(lang, "DetailEncrypted").to_string());
                    }
                    if fl.is_empty() {
                        fl.push(t(lang, "DetailNone").to_string());
                    }
                    row(ui, t(lang, "DetailFlags"), fl.join(", "));
                }
            });
        if !e.is_dir && !e.resident && !e.runs.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new(t(lang, "DetailRuns")).strong().color(C_TEXT));
            for (i, r) in e.runs.iter().take(12).enumerate() {
                let line = match r.lcn {
                    Some(l) => format!("#{} LCN {} ({} clusters)", i, l, r.clusters),
                    None => format!("#{} sparse ({} clusters)", i, r.clusters),
                };
                ui.label(RichText::new(line).color(C_TEXT2).size(11.5));
            }
            if e.runs.len() > 12 {
                ui.label(
                    RichText::new(tf(lang, "DetailRunsMore", &[Arg::from(e.runs.len())]))
                        .color(C_TEXT2)
                        .size(11.5),
                );
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(t(lang, "DetailHint"))
                    .color(C_TEXT3)
                    .size(11.0),
            );
        }
    }

    // ----------------------------------------------------------- carve tab

    fn ui_carve_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let idle = !self.busy();
        ui.horizontal(|ui| {
            let start = ui.add_enabled(
                idle,
                egui::Button::new(RichText::new(t(lang, "CarveStart")).color(C_WHITE))
                    .fill(C_ACCENT.linear_multiply(0.75)),
            );
            if start.clicked() {
                self.start_carve();
            }
            if ui
                .add_enabled(self.carving, egui::Button::new(t(lang, "Stop")))
                .clicked()
            {
                self.carve_cancel.store(true, Ordering::Relaxed);
            }
            ui.checkbox(&mut self.carve_free_only, t(lang, "CarveFreeOnly"));
            ui.label(RichText::new(t(lang, "CarveMaxSize")).color(C_TEXT2));
            ui.add(egui::DragValue::new(&mut self.carve_max_mb).range(1..=8192));
            ui.label(RichText::new(t(lang, "CarveTargets")).color(C_TEXT2));
        });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tf(
                    lang,
                    "CarveHits",
                    &[Arg::from(self.carve_hits.len()), Arg::from(self.carve_scanned)],
                ))
                .color(C_TEXT2),
            );
            ui.separator();
            if ui.button(t(lang, "SelectAllVisible")).clicked() {
                for c in self.carve_checked.iter_mut() {
                    *c = true;
                }
            }
            if ui.button(t(lang, "ClearSelection")).clicked() {
                for c in self.carve_checked.iter_mut() {
                    *c = false;
                }
            }
            let selected = self.count_checked_carve();
            let rec_label = tf(lang, "RecoverSelected", &[Arg::from(selected)]);
            if ui
                .add_enabled(
                    idle && selected > 0,
                    egui::Button::new(RichText::new(rec_label).color(C_WHITE))
                        .fill(C_GREEN.linear_multiply(0.75)),
                )
                .clicked()
            {
                self.start_carve_recover();
            }
            if self.recovering
                && ui
                    .add_enabled(true, egui::Button::new(t(lang, "RecoverStop")))
                    .clicked()
            {
                self.recover_cancel.store(true, Ordering::Relaxed);
            }
            ui.separator();
            ui.label(RichText::new(t(lang, "OutDir")).color(C_TEXT2));
            ui.add(egui::TextEdit::singleline(&mut self.out_dir).desired_width(250.0));
            if ui.button(t(lang, "Browse")).clicked() {
                if let Some(dir) = rfd::FileDialog::new()
                    .set_directory(Path::new(self.out_dir.trim()))
                    .pick_folder()
                {
                    self.out_dir = dir.to_string_lossy().to_string();
                    self.save_settings();
                }
            }
        });
        if let (Some(v), Some(o)) = (
            volume_letter(&self.volume_path),
            out_dir_letter(&self.out_dir),
        ) {
            if v == o {
                ui.label(RichText::new(t(lang, "SameVolumeWarn")).color(C_AMBER));
            }
        }
        if (self.carving || self.recovering) && !self.prog_text.is_empty() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::ProgressBar::new(self.prog_frac)
                        .desired_width(360.0)
                        .show_percentage(),
                );
                ui.label(RichText::new(&self.prog_text).color(C_TEXT2));
            });
        }
        ui.add_space(4.0);

        // ---- live fragment salvage card
        ui.group(|ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(t(lang, "SalvageTitle")).strong().color(C_CYAN));
            });
            ui.label(
                RichText::new(t(lang, "SalvageDesc"))
                    .color(C_TEXT2)
                    .size(11.0),
            );
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(t(lang, "SalvageNeedle")).color(C_TEXT2));
                ui.add(
                    egui::TextEdit::singleline(&mut self.salvage_needle).desired_width(180.0),
                );
                ui.label(RichText::new(t(lang, "SalvagePasses")).color(C_TEXT2));
                ui.add(egui::DragValue::new(&mut self.salvage_passes).range(1..=20));
                ui.label(RichText::new(t(lang, "SalvageBefore")).color(C_TEXT2));
                ui.add(egui::DragValue::new(&mut self.salvage_before_kb).range(0..=65536));
                ui.label(RichText::new(t(lang, "SalvageAfter")).color(C_TEXT2));
                ui.add(egui::DragValue::new(&mut self.salvage_after_kb).range(0..=131072));
                ui.checkbox(&mut self.salvage_utf16, t(lang, "SalvageUtf16"));
            });
            ui.horizontal(|ui| {
                let start = ui.add_enabled(
                    idle,
                    egui::Button::new(RichText::new(t(lang, "SalvageStart")).color(C_WHITE))
                        .fill(C_CYAN.linear_multiply(0.65)),
                );
                if start.clicked() {
                    self.start_salvage();
                }
                if ui
                    .add_enabled(self.salvaging, egui::Button::new(t(lang, "Stop")))
                    .clicked()
                {
                    self.salvage_cancel.store(true, Ordering::Relaxed);
                }
                ui.label(
                    RichText::new(tf(
                        lang,
                        "SalvageSaved",
                        &[
                            Arg::from(self.salvage_saved),
                            Arg::from(self.salvage_saved_bytes),
                        ],
                    ))
                    .color(C_TEXT2),
                );
                if self.salvaging && !self.prog_text.is_empty() {
                    ui.add(
                        egui::ProgressBar::new(self.prog_frac)
                            .desired_width(260.0)
                            .show_percentage(),
                    );
                    ui.label(RichText::new(&self.prog_text).color(C_TEXT2).size(11.0));
                }
            });
        });
        ui.add_space(4.0);

        // ---- carve hits table
        let row_h = 20.0;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.allocate_ui_with_layout(
                egui::vec2(COL_CHECK, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(COL_CHECK, 18.0));
                    ui.label("");
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(CARVE_COL_KIND, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(CARVE_COL_KIND, 18.0));
                    ui.label(RichText::new(t(lang, "ColKind")).strong());
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(CARVE_COL_OFF, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(CARVE_COL_OFF, 18.0));
                    ui.label(RichText::new(t(lang, "ColOffset")).strong());
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(CARVE_COL_SIZE, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(CARVE_COL_SIZE, 18.0));
                    ui.label(RichText::new(t(lang, "ColSize")).strong());
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(CARVE_COL_NAME, 18.0),
                Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_size(egui::vec2(CARVE_COL_NAME, 18.0));
                    ui.label(RichText::new(t(lang, "ColOutName")).strong());
                },
            );
        });
        ui.separator();
        let avail_h = (ui.available_height() - 2.0).max(60.0);
        let n = self.carve_hits.len();
        egui::ScrollArea::both()
            .max_height(avail_h)
            .auto_shrink([false, false])
            .show_rows(ui, row_h, n, |ui, range| {
                let mut preview_req: Option<CarveHit> = None;
                for i in range {
                    let hit = self.carve_hits[i].clone();
                    let (kind, start, size, name) = (hit.kind.clone(), hit.start, hit.size, hit.name.clone());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.allocate_ui_with_layout(
                            egui::vec2(COL_CHECK, 18.0),
                            Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_size(egui::vec2(COL_CHECK, 18.0));
                                let mut chk =
                                    self.carve_checked.get(i).copied().unwrap_or(false);
                                if ui.checkbox(&mut chk, "").changed() {
                                    if let Some(c) = self.carve_checked.get_mut(i) {
                                        *c = chk;
                                    }
                                }
                            },
                        );
                        ui.allocate_ui_with_layout(
                            egui::vec2(CARVE_COL_KIND, 18.0),
                            Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_size(egui::vec2(CARVE_COL_KIND, 18.0));
                                ui.label(kind);
                            },
                        );
                        ui.allocate_ui_with_layout(
                            egui::vec2(CARVE_COL_OFF, 18.0),
                            Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_size(egui::vec2(CARVE_COL_OFF, 18.0));
                                ui.label(RichText::new(format!("{:#X}", start)).color(C_TEXT2));
                            },
                        );
                        ui.allocate_ui_with_layout(
                            egui::vec2(CARVE_COL_SIZE, 18.0),
                            Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                ui.set_min_size(egui::vec2(CARVE_COL_SIZE, 18.0));
                                ui.label(fmt_size(size));
                            },
                        );
                        ui.allocate_ui_with_layout(
                            egui::vec2(CARVE_COL_NAME, 18.0),
                            Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_size(egui::vec2(CARVE_COL_NAME, 18.0));
                                if ui.selectable_label(false, clip_str(&name, 44)).clicked() {
                                    preview_req = Some(hit.clone());
                                }
                            },
                        );
                    });
                }
                if let Some(h) = preview_req {
                    let fake = MftEntry {
                        record_no: 0,
                        seq: 0,
                        is_dir: false,
                        name: h.name,
                        namespace: 0,
                        parent_record: 0,
                        parent_seq: 0,
                        full_path: String::new(),
                        size: h.size,
                        allocated: h.size,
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
                        clusters_free: None,
                        byte_start: Some(h.start),
                        byte_len: h.size,
                    };
                    let pv_path = if !self.carve_volume_path.trim().is_empty() {
                        self.carve_volume_path.clone()
                    } else {
                        self.volume_path.clone()
                    };
                    self.spawn_preview(pv_path, fake);
                }
            });
    }

    // -------------------------------------------------------- settings tab

    // ------------------------------------------------------------ disk tab

    fn ui_disk_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let idle = !self.busy();

        ui.group(|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(t(lang, "DiskImageTitle")).strong().color(C_TEXT));
            ui.label(RichText::new(t(lang, "DiskImageHint")).color(C_TEXT2).size(11.0));
            ui.horizontal(|ui| {
                ui.label(RichText::new(t(lang, "DiskImageOut")).color(C_TEXT2));
                ui.add(egui::TextEdit::singleline(&mut self.image_out).desired_width(420.0));
                if ui.button(t(lang, "Browse")).clicked() {
                    if let Some(f) = rfd::FileDialog::new()
                        .add_filter("Image", &["img", "dd", "bin"])
                        .set_file_name("volume.img")
                        .save_file()
                    {
                        self.image_out = f.to_string_lossy().to_string();
                        self.save_settings();
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        idle,
                        egui::Button::new(RichText::new(t(lang, "DiskImageStart")).color(C_WHITE))
                            .fill(C_ACCENT.linear_multiply(0.75)),
                    )
                    .clicked()
                {
                    self.start_image();
                }
                if self.imaging && ui.button(t(lang, "Stop")).clicked() {
                    self.image_cancel.store(true, Ordering::Relaxed);
                }
                if !self.image_out.trim().is_empty()
                    && ui
                        .add_enabled(idle, egui::Button::new(t(lang, "DiskImageUse")))
                        .clicked()
                {
                    self.volume_path = self.image_out.trim().to_string();
                    self.include_existing = true;
                }
            });
            if self.imaging && !self.prog_text.is_empty() {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::ProgressBar::new(self.prog_frac)
                            .desired_width(360.0)
                            .show_percentage(),
                    );
                    ui.label(RichText::new(&self.prog_text).color(C_TEXT2));
                });
            }
        });
        ui.add_space(6.0);
        ui.group(|ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(t(lang, "DiskPartTitle")).strong().color(C_TEXT));
            ui.label(RichText::new(t(lang, "DiskPartHint")).color(C_TEXT2).size(11.0));
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        idle,
                        egui::Button::new(RichText::new(t(lang, "DiskPartStart")).color(C_WHITE))
                            .fill(C_ACCENT.linear_multiply(0.75)),
                    )
                    .clicked()
                {
                    self.start_partition_scan();
                }
                if self.part_scanning && ui.button(t(lang, "Stop")).clicked() {
                    self.part_cancel.store(true, Ordering::Relaxed);
                }
                ui.label(
                    RichText::new(tf(lang, "DiskPartCount", &[Arg::from(self.part_hits.len())]))
                        .color(C_TEXT2),
                );
            });
            if self.part_scanning && !self.prog_text.is_empty() {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::ProgressBar::new(self.prog_frac)
                            .desired_width(360.0)
                            .show_percentage(),
                    );
                    ui.label(RichText::new(&self.prog_text).color(C_TEXT2));
                });
            }
        });
        ui.add_space(4.0);

        let target: Option<String> = self.part_selected.and_then(|i| {
            self.part_hits.get(i).map(|h| {
                let src = if !self.part_volume_path.trim().is_empty() {
                    self.part_volume_path.trim()
                } else {
                    self.volume_path.trim()
                };
                let base = crate::volume::split_range_syntax(src).0.trim();
                if h.size > 0 {
                    format!("{}@0x{:X}+0x{:X}", base, h.offset, h.size)
                } else {
                    format!("{}@0x{:X}", base, h.offset)
                }
            })
        });
        if let Some(tgt) = &target {
            if ui
                .add_enabled(idle, egui::Button::new(t(lang, "DiskPartUse")))
                .clicked()
            {
                self.volume_path = tgt.clone();
                self.include_existing = true;
                self.log(tf(lang, "LogPartTarget", &[Arg::from(tgt.as_str())]));
            }
            ui.label(RichText::new(tgt.as_str()).color(C_TEXT2).monospace().size(11.0));
        }
        let avail_h = (ui.available_height() - 2.0).max(60.0);
        egui::ScrollArea::vertical()
            .id_salt("part_list_scroll")
            .max_height(avail_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, h) in self.part_hits.iter().enumerate() {
                    let src_label = if h.source == "SIG" {
                        t(lang, "PartSourceSig")
                    } else {
                        h.source.as_str()
                    };
                    let text = format!(
                        "#{:<3} {:#014X}  {:>10}  {:<7} [{}] {}",
                        i + 1,
                        h.offset,
                        fmt_size(h.size),
                        h.kind,
                        src_label,
                        h.note
                    );
                    if ui
                        .selectable_label(
                            self.part_selected == Some(i),
                            RichText::new(text).monospace().size(12.0),
                        )
                        .clicked()
                    {
                        self.part_selected = Some(i);
                    }
                }
            });
    }

    // ------------------------------------------------------- preview window

    fn ui_preview_window(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        let mut set_mode: Option<PreviewMode> = None;
        let mut open;
        if let Some(pv) = self.preview.as_ref() {
            open = pv.open;
            egui::Window::new(t(lang, "PreviewTitle"))
                .open(&mut open)
                .default_size([980.0, 640.0])
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(clip_str(&pv.title, 70)).strong().color(C_TEXT));
                        ui.label(
                            RichText::new(format!(
                                "{} ({} B)",
                                fmt_size(pv.total_size),
                                pv.total_size
                            ))
                            .color(C_TEXT2),
                        );
                    });
                    ui.horizontal_wrapped(|ui| {
                        let (d, ff, z) = pv.clusters;
                        ui.label(
                            RichText::new(tf(
                                lang,
                                "PreviewStats",
                                &[
                                    Arg::from(d),
                                    Arg::from(ff),
                                    Arg::from(z),
                                    Arg::from(pv.cluster_size),
                                ],
                            ))
                            .color(C_TEXT2),
                        );
                        if pv.truncated {
                            ui.label(RichText::new(t(lang, "PreviewTruncated")).color(C_AMBER));
                        }
                        if ui
                            .selectable_label(
                                self.preview_mode == PreviewMode::Hex,
                                t(lang, "PreviewHex"),
                            )
                            .clicked()
                        {
                            set_mode = Some(PreviewMode::Hex);
                        }
                        if ui
                            .selectable_label(
                                self.preview_mode == PreviewMode::Text,
                                t(lang, "PreviewText"),
                            )
                            .clicked()
                        {
                            set_mode = Some(PreviewMode::Text);
                        }
                    });
                    if let Some(img) = &pv.image {
                        ui.separator();
                        let (w, h) = pv.image_dims;
                        let s = (600.0 / w.max(1) as f32).min(1.0);
                        ui.add(egui::Image::new(egui::load::SizedTexture::new(
                            img.id(),
                            egui::vec2(w as f32 * s, h as f32 * s),
                        )));
                    } else if let Some(err) = &pv.image_err {
                        ui.label(RichText::new(err.as_str()).color(C_AMBER));
                    }
                    ui.separator();
                    match self.preview_mode {
                        PreviewMode::Hex => {
                            let rows = (pv.data.len() + 15) / 16;
                            egui::ScrollArea::vertical()
                                .id_salt("preview_hex_scroll")
                                .auto_shrink([false, false])
                                .max_height(ui.available_height().max(120.0))
                                .show_rows(ui, 16.0, rows, |ui, range| {
                                    for r in range {
                                        let start = r * 16;
                                        let end = (start + 16).min(pv.data.len());
                                        let (off, hex, asc) =
                                            preview::hex_row(start as u64, &pv.data[start..end]);
                                        ui.label(
                                            RichText::new(format!("{}  {} |{}|", off, hex, asc))
                                                .monospace()
                                                .size(12.0)
                                                .color(C_TEXT),
                                        );
                                    }
                                });
                        }
                        PreviewMode::Text => {
                            let text = String::from_utf8_lossy(&pv.data).into_owned();
                            egui::ScrollArea::vertical()
                                .id_salt("preview_text_scroll")
                                .auto_shrink([false, false])
                                .max_height(ui.available_height().max(120.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(text)
                                            .monospace()
                                            .size(12.0)
                                            .color(C_TEXT),
                                    );
                                });
                        }
                    }
                });
        } else {
            return;
        }
        if let Some(m) = set_mode {
            self.preview_mode = m;
        }
        if let Some(pv) = self.preview.as_mut() {
            pv.open = open;
        }
        if !open {
            self.preview = None;
        }
    }

    fn ui_settings_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let mut changed = false;
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t(lang, "SetLanguage")).strong().color(C_TEXT));
                    let old = self.lang;
                    egui::ComboBox::from_id_salt("lang_combo")
                        .width(180.0)
                        .selected_text(LANG_LABELS[self.lang])
                        .show_ui(ui, |ui| {
                            for (i, label) in LANG_LABELS.iter().enumerate() {
                                ui.selectable_value(&mut self.lang, i, *label);
                            }
                        });
                    if self.lang != old {
                        crate::i18n::set_lang(self.lang);
                        changed = true;
                    }
                });
                ui.add_space(4.0);
                ui.label(RichText::new(t(lang, "SetOutput")).strong().color(C_TEXT));
                ui.horizontal(|ui| {
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.out_dir).desired_width(460.0),
                    );
                    if r.changed() {
                        changed = true;
                    }
                    if ui.button(t(lang, "Browse")).clicked() {
                        if let Some(dir) = rfd::FileDialog::new()
                            .set_directory(Path::new(self.out_dir.trim()))
                            .pick_folder()
                        {
                            self.out_dir = dir.to_string_lossy().to_string();
                            changed = true;
                        }
                    }
                });
                ui.label(
                    RichText::new(t(lang, "SetOutputHint"))
                        .color(C_TEXT2)
                        .size(11.0),
                );
            });
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(t(lang, "SetDefaults")).strong().color(C_TEXT));
                ui.horizontal(|ui| {
                    if ui
                        .checkbox(&mut self.carve_free_only, t(lang, "CarveFreeOnly"))
                        .changed()
                    {
                        changed = true;
                    }
                });
                ui.label(
                    RichText::new(t(lang, "SetCarveFreeHint"))
                        .color(C_TEXT2)
                        .size(11.0),
                );
                if ui
                    .checkbox(&mut self.preserve_tree, t(lang, "SetPreserveTree"))
                    .changed()
                {
                    changed = true;
                }
            });
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(t(lang, "SetRecoverPolicy")).strong().color(C_TEXT));
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t(lang, "SetNameConflict")).color(C_TEXT2));
                    egui::ComboBox::from_id_salt("conflict_combo")
                        .selected_text(t(lang, conflict_key(self.rc_conflict)))
                        .show_ui(ui, |ui| {
                            for c in [
                                NameConflict::Rename,
                                NameConflict::Skip,
                                NameConflict::Overwrite,
                                NameConflict::OverwriteOlder,
                                NameConflict::OverwriteSmaller,
                                NameConflict::OverwriteBigger,
                            ] {
                                if ui
                                    .selectable_label(self.rc_conflict == c, t(lang, conflict_key(c)))
                                    .clicked()
                                {
                                    self.rc_conflict = c;
                                    changed = true;
                                }
                            }
                        });
                });
                if ui
                    .checkbox(&mut self.rc_skip_bad, t(lang, "SetSkipBad"))
                    .changed()
                {
                    changed = true;
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t(lang, "SetBadFill")).color(C_TEXT2));
                    if ui.selectable_label(self.rc_bad_fill == 0x00, "00").clicked() {
                        self.rc_bad_fill = 0x00;
                        changed = true;
                    }
                    if ui.selectable_label(self.rc_bad_fill == 0xFF, "FF").clicked() {
                        self.rc_bad_fill = 0xFF;
                        changed = true;
                    }
                });
            });
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(t(lang, "SetCustomTypes")).strong().color(C_TEXT));
                let path_txt = filetypes::custom_types_path().to_string_lossy().to_string();
                ui.label(
                    RichText::new(tf(
                        lang,
                        "SetCustomTypesInfo",
                        &[Arg::from(self.custom_types_count), Arg::from(path_txt.as_str())],
                    ))
                    .color(C_TEXT2)
                    .size(11.0),
                );
                if ui.button(t(lang, "SetCustomReload")).clicked() {
                    let (n, errs) = filetypes::load_custom_types();
                    self.custom_types_count = n;
                    self.log(tf(lang, "LogCustomTypes", &[Arg::from(n)]));
                    for e in errs.iter().take(5) {
                        self.log(tf(lang, "LogCustomTypeErr", &[Arg::from(e.as_str())]));
                    }
                }
            });
            ui.add_space(8.0);
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t(lang, "SetAdmin")).strong().color(C_TEXT));
                    let (txt, col) = if self.is_admin {
                        (t(lang, "AdminYes"), C_GREEN)
                    } else {
                        (t(lang, "AdminNo"), C_RED)
                    };
                    ui.label(RichText::new(txt).color(col));
                    if !self.is_admin && ui.button(t(lang, "RestartAdmin")).clicked() {
                        match winutil::relaunch_elevated() {
                            Ok(()) => self.log(t(lang, "LogElevateRequest")),
                            Err(e) => self.log(e),
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t(lang, "SetVersion")).strong().color(C_TEXT));
                    ui.label(RichText::new(env!("CARGO_PKG_VERSION")).color(C_TEXT2));
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t(lang, "SetLicense")).strong().color(C_TEXT));
                    ui.label(RichText::new("MIT License").color(C_TEXT2));
                });
            });
        });
        if changed {
            self.save_settings();
        }
    }

    fn ui_log_area(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.group(|ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(t(lang, "LogTitle")).strong().color(C_TEXT));
                if ui.button(t(lang, "LogClear")).clicked() {
                    self.log_lines.clear();
                }
            });
            let log_h = 76.0;
            egui::ScrollArea::vertical()
                .id_salt("log_scroll")
                .max_height(log_h)
                .min_scrolled_height(log_h)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for line in &self.log_lines {
                        ui.label(
                            RichText::new(line)
                                .monospace()
                                .size(11.0)
                                .color(C_TEXT2),
                        );
                    }
                });
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_messages();
        let ctx = ui.ctx().clone();
        if let Some((w, h, rgba)) = self.pending_preview_image.take() {
            if let Some(pv) = self.preview.as_mut() {
                let ci = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
                pv.image = Some(ctx.load_texture(
                    "burrow_preview_image",
                    ci,
                    egui::TextureOptions::LINEAR,
                ));
                pv.image_dims = (w, h);
            }
        }
        if self.busy() || self.preview_loading {
            ctx.request_repaint_after(Duration::from_millis(60));
        }
        let full = ui.max_rect();
        ui.painter()
            .rect_filled(full, CornerRadius::ZERO, C_APP_BG);

        let title_rect = Rect::from_min_size(full.min, Vec2::new(full.width(), TITLE_H));
        self.title_bar(ui, &ctx, title_rect);
        let nav_rect = Rect::from_min_size(
            Pos2::new(full.min.x, full.min.y + TITLE_H),
            Vec2::new(full.width(), NAV_H),
        );
        self.nav_bar(ui, nav_rect);
        let foot_rect = Rect::from_min_size(
            Pos2::new(full.min.x, full.max.y - FOOT_H),
            Vec2::new(full.width(), FOOT_H),
        );
        self.footer(ui, foot_rect);
        self.handle_resize(&ctx, full);

        let content = Rect::from_min_size(
            Pos2::new(full.min.x, full.min.y + TITLE_H + NAV_H),
            Vec2::new(
                full.width(),
                (full.height() - TITLE_H - NAV_H - FOOT_H).max(120.0),
            ),
        );
        let inner = content.shrink2(Vec2::new(20.0, 12.0));
        const LOG_H: f32 = 124.0;
        let tab_h = (inner.height() - LOG_H - 6.0).max(120.0);
        let tab_rect = Rect::from_min_size(inner.min, Vec2::new(inner.width(), tab_h));
        let mut cui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(tab_rect)
                .layout(Layout::top_down(egui::Align::LEFT)),
        );
        match self.tab {
            Tab::Mft => self.ui_mft_tab(&mut cui),
            Tab::Carve => self.ui_carve_tab(&mut cui),
            Tab::Disk => self.ui_disk_tab(&mut cui),
            Tab::Settings => self.ui_settings_tab(&mut cui),
        }
        let log_rect = Rect::from_min_size(
            Pos2::new(inner.min.x, inner.max.y - LOG_H),
            Vec2::new(inner.width(), LOG_H),
        );
        let mut log_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(log_rect)
                .layout(Layout::top_down(egui::Align::LEFT)),
        );
        self.ui_log_area(&mut log_ui);
        self.ui_preview_window(&ctx);
    }
}
