//! Software RAID virtual volume backend (`Sync`):
//!   - JBOD (linear concatenation)
//!   - RAID 0 (striped)
//!   - RAID 1 (mirrored with automatic failover)
//!   - RAID 5 (Left-Sym, Left-Async, Right-Sym, Right-Async; degraded XOR rebuild)
//!   - RAID 10 (striped mirrors with failover)
//!
//! URI syntax:
//!   `raid://<level>?stripe=<bytes>&m=<path1>&m=<path2>...`
//! Use `MISSING` as a member path for a missing/failed disk.

use std::io::ErrorKind;

use crate::volume::Volume;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RaidLevel {
    Jbod,
    Raid0,
    Raid1,
    Raid5LeftSym,
    Raid5LeftAsync,
    Raid5RightSym,
    Raid5RightAsync,
    Raid10,
}

impl RaidLevel {
    pub fn key(self) -> &'static str {
        match self {
            RaidLevel::Jbod => "jbod",
            RaidLevel::Raid0 => "raid0",
            RaidLevel::Raid1 => "raid1",
            RaidLevel::Raid5LeftSym => "raid5ls",
            RaidLevel::Raid5LeftAsync => "raid5la",
            RaidLevel::Raid5RightSym => "raid5rs",
            RaidLevel::Raid5RightAsync => "raid5ra",
            RaidLevel::Raid10 => "raid10",
        }
    }

    pub fn from_key(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "jbod" => Some(RaidLevel::Jbod),
            "raid0" | "0" => Some(RaidLevel::Raid0),
            "raid1" | "1" => Some(RaidLevel::Raid1),
            "raid5ls" | "raid5" | "5" => Some(RaidLevel::Raid5LeftSym),
            "raid5la" => Some(RaidLevel::Raid5LeftAsync),
            "raid5rs" => Some(RaidLevel::Raid5RightSym),
            "raid5ra" => Some(RaidLevel::Raid5RightAsync),
            "raid10" | "10" => Some(RaidLevel::Raid10),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RaidLevel::Jbod => "JBOD",
            RaidLevel::Raid0 => "RAID 0",
            RaidLevel::Raid1 => "RAID 1",
            RaidLevel::Raid5LeftSym => "RAID 5 (Left-Sym)",
            RaidLevel::Raid5LeftAsync => "RAID 5 (Left-Async)",
            RaidLevel::Raid5RightSym => "RAID 5 (Right-Sym)",
            RaidLevel::Raid5RightAsync => "RAID 5 (Right-Async)",
            RaidLevel::Raid10 => "RAID 10",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RaidConfig {
    pub level: RaidLevel,
    pub stripe_size: u64,
    pub members: Vec<Option<String>>,
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b'&' => out.push_str("%26"),
            b'=' => out.push_str("%3D"),
            b'?' => out.push_str("%3F"),
            b' ' => out.push_str("%20"),
            _ => out.push(b as char),
        }
    }
    out
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

impl RaidConfig {
    pub fn to_uri(&self) -> String {
        let mut s = format!("raid://{}?stripe={}", self.level.key(), self.stripe_size.max(512));
        for m in &self.members {
            match m {
                Some(p) if !p.trim().is_empty() => {
                    s.push_str("&m=");
                    s.push_str(&pct_encode(p.trim()));
                }
                _ => s.push_str("&m=MISSING"),
            }
        }
        s
    }

    pub fn parse_uri(uri: &str) -> Result<Self, String> {
        let rest = uri
            .strip_prefix("raid://")
            .ok_or_else(|| crate::i18n::tr("ErrRaidSpec").to_string())?;
        let (level_str, query) = match rest.split_once('?') {
            Some((a, b)) => (a, b),
            None => return Err(crate::i18n::tr("ErrRaidSpec").to_string()),
        };
        let level = RaidLevel::from_key(level_str)
            .ok_or_else(|| crate::i18n::tr("ErrRaidSpec").to_string())?;
        let mut stripe_size = 64 * 1024u64;
        let mut members: Vec<Option<String>> = Vec::new();
        for part in query.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                match k {
                    "stripe" => {
                        if let Ok(n) = v.parse::<u64>() {
                            if n >= 512 {
                                stripe_size = n;
                            }
                        }
                    }
                    "m" => {
                        let dec = pct_decode(v);
                        if dec.eq_ignore_ascii_case("MISSING") || dec.trim().is_empty() {
                            members.push(None);
                        } else {
                            members.push(Some(dec));
                        }
                    }
                    _ => {}
                }
            }
        }
        if members.is_empty() {
            return Err(crate::i18n::tr("ErrRaidSpec").to_string());
        }
        Ok(RaidConfig {
            level,
            stripe_size,
            members,
        })
    }
}

pub struct RaidVolume {
    level: RaidLevel,
    stripe_size: u64,
    members: Vec<Option<Volume>>,
    member_sizes: Vec<u64>,
    total_size: u64,
}

impl RaidVolume {
    pub fn open(uri: &str) -> Result<Self, String> {
        let cfg = RaidConfig::parse_uri(uri)?;
        let n = cfg.members.len();
        let mut members: Vec<Option<Volume>> = Vec::with_capacity(n);
        let mut member_sizes: Vec<u64> = Vec::with_capacity(n);
        let mut live_count = 0usize;
        for m in &cfg.members {
            match m {
                Some(path) => {
                    let v = Volume::open(path)?;
                    let sz = v.total_length().unwrap_or(0);
                    member_sizes.push(sz);
                    members.push(Some(v));
                    live_count += 1;
                }
                None => {
                    member_sizes.push(0);
                    members.push(None);
                }
            }
        }
        if live_count == 0 {
            return Err(crate::i18n::tr("ErrRaidMembers").to_string());
        }
        let min_live = member_sizes
            .iter()
            .copied()
            .filter(|&s| s > 0)
            .min()
            .unwrap_or(0);
        let total_size = match cfg.level {
            RaidLevel::Jbod => member_sizes.iter().sum(),
            RaidLevel::Raid0 => {
                if live_count != n {
                    return Err(crate::i18n::tr("ErrRaidMembers").to_string());
                }
                min_live.saturating_mul(n as u64)
            }
            RaidLevel::Raid1 => min_live,
            RaidLevel::Raid5LeftSym
            | RaidLevel::Raid5LeftAsync
            | RaidLevel::Raid5RightSym
            | RaidLevel::Raid5RightAsync => {
                if n < 3 || live_count < n - 1 {
                    return Err(crate::i18n::tr("ErrRaidMembers").to_string());
                }
                min_live.saturating_mul((n - 1) as u64)
            }
            RaidLevel::Raid10 => {
                if n < 2 || n % 2 != 0 {
                    return Err(crate::i18n::tr("ErrRaidMembers").to_string());
                }
                let pairs = (n / 2) as u64;
                for p in 0..pairs as usize {
                    if members[p * 2].is_none() && members[p * 2 + 1].is_none() {
                        return Err(crate::i18n::tr("ErrRaidMembers").to_string());
                    }
                }
                min_live.saturating_mul(pairs)
            }
        };
        Ok(RaidVolume {
            level: cfg.level,
            stripe_size: cfg.stripe_size.max(512),
            members,
            member_sizes,
            total_size,
        })
    }

    pub fn size(&self) -> u64 {
        self.total_size
    }

    fn read_member_exact(&self, idx: usize, off: u64, dst: &mut [u8]) -> std::io::Result<()> {
        let vol = self
            .members
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "missing RAID member"))?;
        let mut done = 0usize;
        while done < dst.len() {
            let n = vol.read_at(off + done as u64, &mut dst[done..])?;
            if n == 0 {
                return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "short RAID read"));
            }
            done += n;
        }
        Ok(())
    }

    /// Map RAID 5 (stripe_row, col_in_row) -> (data_disk_index).
    fn raid5_disk(&self, row: u64, col: usize) -> usize {
        let n = self.members.len();
        match self.level {
            RaidLevel::Raid5LeftSym => {
                let parity = (n - 1) - ((row as usize) % n);
                (parity + 1 + col) % n
            }
            RaidLevel::Raid5LeftAsync => {
                let parity = (n - 1) - ((row as usize) % n);
                if col < parity { col } else { col + 1 }
            }
            RaidLevel::Raid5RightSym => {
                let parity = (row as usize) % n;
                (parity + 1 + col) % n
            }
            _ => {
                // Right-Async
                let parity = (row as usize) % n;
                if col < parity { col } else { col + 1 }
            }
        }
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || offset >= self.total_size {
            return Ok(0);
        }
        let want = (self.total_size - offset).min(buf.len() as u64) as usize;
        let out = &mut buf[..want];
        let stripe = self.stripe_size;
        let n = self.members.len();

        match self.level {
            RaidLevel::Jbod => {
                let mut done = 0usize;
                while done < want {
                    let mut pos = offset + done as u64;
                    let mut found = false;
                    for (i, &msz) in self.member_sizes.iter().enumerate() {
                        if pos < msz {
                            let take = (msz - pos).min((want - done) as u64) as usize;
                            self.read_member_exact(i, pos, &mut out[done..done + take])?;
                            done += take;
                            found = true;
                            break;
                        }
                        pos -= msz;
                    }
                    if !found {
                        break;
                    }
                }
                Ok(done)
            }
            RaidLevel::Raid0 => {
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let chunk_idx = pos / stripe;
                    let in_chunk = pos % stripe;
                    let take = ((stripe - in_chunk).min((want - done) as u64)) as usize;
                    let disk = (chunk_idx as usize) % n;
                    let row = chunk_idx / (n as u64);
                    self.read_member_exact(disk, row * stripe + in_chunk, &mut out[done..done + take])?;
                    done += take;
                }
                Ok(done)
            }
            RaidLevel::Raid1 => {
                for i in 0..n {
                    if self.members[i].is_some()
                        && self.read_member_exact(i, offset, out).is_ok()
                    {
                        return Ok(want);
                    }
                }
                Err(std::io::Error::new(ErrorKind::Other, "all RAID 1 mirrors failed"))
            }
            RaidLevel::Raid5LeftSym
            | RaidLevel::Raid5LeftAsync
            | RaidLevel::Raid5RightSym
            | RaidLevel::Raid5RightAsync => {
                let data_disks = (n - 1) as u64;
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let chunk_idx = pos / stripe;
                    let in_chunk = pos % stripe;
                    let take = ((stripe - in_chunk).min((want - done) as u64)) as usize;
                    let row = chunk_idx / data_disks;
                    let col = (chunk_idx % data_disks) as usize;
                    let disk = self.raid5_disk(row, col);
                    let phys_off = row * stripe + in_chunk;
                    let dst = &mut out[done..done + take];
                    if self.read_member_exact(disk, phys_off, dst).is_err() {
                        // Degraded mode: reconstruct via XOR of all remaining N-1 disks.
                        dst.fill(0);
                        let mut tmp = vec![0u8; take];
                        for other in 0..n {
                            if other == disk {
                                continue;
                            }
                            self.read_member_exact(other, phys_off, &mut tmp)?;
                            for (a, b) in dst.iter_mut().zip(tmp.iter()) {
                                *a ^= *b;
                            }
                        }
                    }
                    done += take;
                }
                Ok(done)
            }
            RaidLevel::Raid10 => {
                let pairs = (n / 2) as u64;
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let chunk_idx = pos / stripe;
                    let in_chunk = pos % stripe;
                    let take = ((stripe - in_chunk).min((want - done) as u64)) as usize;
                    let pair = (chunk_idx % pairs) as usize;
                    let row = chunk_idx / pairs;
                    let phys_off = row * stripe + in_chunk;
                    let dst = &mut out[done..done + take];
                    let d0 = pair * 2;
                    let d1 = pair * 2 + 1;
                    if self.read_member_exact(d0, phys_off, dst).is_err() {
                        self.read_member_exact(d1, phys_off, dst)?;
                    }
                    done += take;
                }
                Ok(done)
            }
        }
    }
}
