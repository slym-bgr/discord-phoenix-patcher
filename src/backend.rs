// Backend for the Phoenix / Legacy client switcher: PE gate patch on Windows,
// native client verification elsewhere, backup/restore, launcher state,
// provisioning, process detection and launching.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::platform;

pub use crate::platform::SessionInfo;

// Phoenix 2.0.101989 startup-check predicate (sub_1508C426C). The VA below is
// the reference build location and the legacy fallback; patching normally
// locates the function by byte signature so rebuilds that move it still work.
pub const TARGET_VA: u64 = 0x1508C426C;

const ORIGINAL_PREFIX: [u8; 16] = [
    0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x83, 0xec, 0x78,
];
const PATCH_RETURN_1: [u8; 3] = [0xb0, 0x01, 0xc3];

const SECTION_EXECUTE: u32 = 0x2000_0000;
const SCAN_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const MAX_SIGNATURE_CANDIDATES: usize = 8;

/// One masked byte window of the startup-check function. Windows begin at or
/// after offset 3 so they match both the original and the patched entry, while
/// bytes holding rel32/RIP-relative operands are wildcarded.
struct GateSignature {
    /// Byte offset of the window relative to the function entry.
    offset: u64,
    bytes: &'static [u8],
    /// Indices inside `bytes` that hold build-specific displacements.
    wildcards: &'static [u16],
}

const GATE_SIGNATURES: [GateSignature; 6] = [
    GateSignature { offset: 0x3, bytes: &SIG0_BYTES, wildcards: &SIG0_WILD },
    GateSignature { offset: 0x40, bytes: &SIG1_BYTES, wildcards: &SIG1_WILD },
    GateSignature { offset: 0x80, bytes: &SIG2_BYTES, wildcards: &SIG2_WILD },
    GateSignature { offset: 0xc0, bytes: &SIG3_BYTES, wildcards: &SIG3_WILD },
    GateSignature { offset: 0x100, bytes: &SIG4_BYTES, wildcards: &SIG4_WILD },
    GateSignature { offset: 0x140, bytes: &SIG5_BYTES, wildcards: &SIG5_WILD },
];

// Each window is unique across the reference .text section even with its
// displacement bytes masked.

// window 0: func+0x3, len 96, wildcards 8
const SIG0_BYTES: [u8; 96] = [
    0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x83, 0xec, 0x78, 0xb0, 0x02, 0x83,
    0xb9, 0x70, 0x38, 0x00, 0x00, 0x02, 0x0f, 0x84, 0x6c, 0x01, 0x00, 0x00, 0x48, 0x89, 0xcf, 0x48,
    0x83, 0xb9, 0xe0, 0xbb, 0x00, 0x00, 0xff, 0x0f, 0x84, 0x5b, 0x01, 0x00, 0x00, 0x80, 0xbf, 0x45,
    0x0d, 0x00, 0x00, 0x00, 0x0f, 0x85, 0x4e, 0x01, 0x00, 0x00, 0x80, 0xbf, 0x20, 0x20, 0x00, 0x00,
    0x01, 0x0f, 0x85, 0x41, 0x01, 0x00, 0x00, 0x44, 0x8a, 0xaf, 0x26, 0xc4, 0x00, 0x00, 0x48, 0x8d,
    0x05, 0xd4, 0xc7, 0xef, 0x08, 0x4c, 0x8d, 0x3d, 0x15, 0xc7, 0xef, 0x08, 0x45, 0x84, 0xed, 0x4c,
];
const SIG0_WILD: [u16; 8] = [81, 82, 83, 84, 88, 89, 90, 91];

// window 1: func+0x40, len 64, wildcards 16
const SIG1_BYTES: [u8; 64] = [
    0x20, 0x00, 0x00, 0x01, 0x0f, 0x85, 0x41, 0x01, 0x00, 0x00, 0x44, 0x8a, 0xaf, 0x26, 0xc4, 0x00,
    0x00, 0x48, 0x8d, 0x05, 0xd4, 0xc7, 0xef, 0x08, 0x4c, 0x8d, 0x3d, 0x15, 0xc7, 0xef, 0x08, 0x45,
    0x84, 0xed, 0x4c, 0x89, 0xfe, 0x48, 0x0f, 0x45, 0xf0, 0x48, 0x8d, 0x05, 0x44, 0xc7, 0xef, 0x08,
    0x4c, 0x8d, 0x25, 0x85, 0xc6, 0xef, 0x08, 0x4c, 0x89, 0xe3, 0x48, 0x0f, 0x45, 0xd8, 0x4c, 0x8d,
];
const SIG1_WILD: [u16; 16] = [20, 21, 22, 23, 27, 28, 29, 30, 44, 45, 46, 47, 51, 52, 53, 54];

// window 2: func+0x80, len 64, wildcards 12
const SIG2_BYTES: [u8; 64] = [
    0x74, 0x24, 0x28, 0x4c, 0x89, 0xf1, 0x48, 0x89, 0xfa, 0x49, 0x89, 0xd8, 0xe8, 0x54, 0x1c, 0xfa,
    0xff, 0x40, 0xb5, 0x02, 0x41, 0x83, 0x3e, 0x02, 0x74, 0x4a, 0x48, 0x8b, 0x44, 0x24, 0x48, 0x4c,
    0x8d, 0x44, 0x24, 0x20, 0x49, 0x89, 0x00, 0x48, 0x8d, 0x0d, 0x76, 0x83, 0xef, 0x08, 0xba, 0x01,
    0x00, 0x00, 0x00, 0xe8, 0xb1, 0x8a, 0xc0, 0xff, 0x48, 0x85, 0xc0, 0x74, 0x14, 0x45, 0x84, 0xed,
];
const SIG2_WILD: [u16; 12] = [13, 14, 15, 16, 42, 43, 44, 45, 52, 53, 54, 55];

// window 3: func+0xc0, len 64, wildcards 8
const SIG3_BYTES: [u8; 64] = [
    0x48, 0x8d, 0x05, 0xed, 0xc6, 0xef, 0x08, 0x4c, 0x0f, 0x45, 0xe0, 0x49, 0x83, 0xc4, 0x38, 0xeb,
    0x0f, 0x48, 0x89, 0xd1, 0x48, 0x85, 0xd2, 0x0f, 0x85, 0xbf, 0x00, 0x00, 0x00, 0x4c, 0x8b, 0x23,
    0x41, 0x8a, 0x2c, 0x24, 0x48, 0x8d, 0x5c, 0x24, 0x28, 0x48, 0x89, 0xd9, 0x48, 0x89, 0xfa, 0x49,
    0x89, 0xf0, 0xe8, 0x87, 0x1b, 0xfa, 0xff, 0x83, 0x3b, 0x02, 0x75, 0x0d, 0xb0, 0x02, 0x40, 0x80,
];
const SIG3_WILD: [u16; 8] = [3, 4, 5, 6, 51, 52, 53, 54];

// window 4: func+0x100, len 64, wildcards 12
const SIG4_BYTES: [u8; 64] = [
    0xfd, 0x02, 0x75, 0x77, 0xe9, 0x82, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x44, 0x24, 0x48, 0x48, 0x8d,
    0x15, 0xff, 0xc6, 0xef, 0x08, 0x48, 0x8d, 0x0d, 0x48, 0xc6, 0xef, 0x08, 0x45, 0x84, 0xed, 0x48,
    0x0f, 0x45, 0xca, 0x41, 0x0f, 0xb6, 0xfd, 0x48, 0x83, 0xcf, 0x02, 0x4c, 0x8d, 0x44, 0x24, 0x20,
    0x49, 0x89, 0x00, 0x48, 0x89, 0xfa, 0xe8, 0x2e, 0x8a, 0xc0, 0xff, 0x48, 0x85, 0xc0, 0x74, 0x14,
];
const SIG4_WILD: [u16; 12] = [17, 18, 19, 20, 24, 25, 26, 27, 55, 56, 57, 58];

// window 5: func+0x140, len 126, wildcards 16
const SIG5_BYTES: [u8; 126] = [
    0x45, 0x84, 0xed, 0x48, 0x8d, 0x05, 0xe2, 0xc6, 0xef, 0x08, 0x4c, 0x0f, 0x45, 0xf8, 0x49, 0x83,
    0xc7, 0x38, 0xeb, 0x0b, 0x48, 0x39, 0xfa, 0x73, 0x51, 0x48, 0x03, 0x16, 0x49, 0x89, 0xd7, 0x31,
    0xc9, 0x41, 0x80, 0x3f, 0x01, 0x0f, 0x94, 0xc1, 0x40, 0x80, 0xfd, 0x02, 0x40, 0x0f, 0xb6, 0xed,
    0x0f, 0x44, 0xe9, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x45, 0xc1, 0x89, 0xe9, 0x40, 0x08, 0xc5,
    0x3c, 0x02, 0xb0, 0x02, 0x75, 0xf5, 0x80, 0xe1, 0x01, 0x89, 0xc8, 0x48, 0x83, 0xc4, 0x78, 0x5b,
    0x5d, 0x5f, 0x5e, 0x41, 0x5c, 0x41, 0x5d, 0x41, 0x5e, 0x41, 0x5f, 0xc3, 0x4c, 0x8d, 0x05, 0xf1,
    0xb1, 0xf1, 0x08, 0xba, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x0d, 0x4c, 0x8d, 0x05, 0xe3, 0xb1, 0xf1,
    0x08, 0x48, 0x89, 0xd1, 0x48, 0x89, 0xfa, 0xe8, 0x88, 0x44, 0x60, 0x03, 0x0f, 0x0b,
];
const SIG5_WILD: [u16; 16] = [6, 7, 8, 9, 95, 96, 97, 98, 109, 110, 111, 112, 120, 121, 122, 123];

#[derive(Clone, Debug)]
pub struct Env {
    /// Directory containing the app exe; `backup/` lives here. `PHOENIX_PATCHER_BASE_DIR`
    /// overrides it.
    pub base_dir: PathBuf,
    /// Discord install root (`%LOCALAPPDATA%\Discord` on Windows,
    /// `~/Library/Application Support/discord` on macOS,
    /// `${XDG_DATA_HOME:-~/.local/share}/discord` on Linux).
    /// `PHOENIX_PATCHER_INSTALL_ROOT` overrides it.
    pub install_root: PathBuf,
}

impl Env {
    pub fn detect() -> Self {
        let base_dir = platform::env_path("PHOENIX_PATCHER_BASE_DIR").unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("."))
        });
        let install_root = platform::env_path("PHOENIX_PATCHER_INSTALL_ROOT")
            .unwrap_or_else(platform::default_install_root);
        Self {
            base_dir,
            install_root,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Original,
    Patched(u8),
    /// Non-Windows clients: verified native binary with no startup patch.
    Native,
    Unknown,
}

impl Gate {
    pub fn is_ready(self) -> bool {
        matches!(self, Gate::Patched(1) | Gate::Native)
    }
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub vsize: u32,
    pub vaddr: u32,
    pub rsize: u32,
    pub roff: u32,
    pub characteristics: u32,
}

impl Section {
    fn is_executable(&self) -> bool {
        self.characteristics & SECTION_EXECUTE != 0
    }
}

#[derive(Clone, Debug)]
pub struct PEInfo {
    pub image_base: u64,
    pub sections: Vec<Section>,
}

impl PEInfo {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let mut dos = [0u8; 0x40];
        f.read_exact(&mut dos)
            .map_err(|_| format!("not a PE file: {}", path.display()))?;
        if &dos[0..2] != b"MZ" {
            return Err(format!("not an MZ executable: {}", path.display()));
        }
        let pe_off = u32::from_le_bytes(dos[0x3c..0x40].try_into().unwrap()) as u64;
        f.seek(SeekFrom::Start(pe_off))
            .map_err(|e| format!("cannot seek PE header: {e}"))?;
        let mut hdr = [0u8; 24];
        f.read_exact(&mut hdr)
            .map_err(|_| format!("truncated PE header: {}", path.display()))?;
        if &hdr[0..4] != b"PE\0\0" {
            return Err(format!("missing PE signature: {}", path.display()));
        }
        let num_sections = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        let opt_size = u16::from_le_bytes([hdr[20], hdr[21]]) as usize;
        if opt_size < 32 {
            return Err("optional header too small".to_string());
        }
        let mut opt = vec![0u8; opt_size];
        f.read_exact(&mut opt)
            .map_err(|_| format!("truncated optional header: {}", path.display()))?;
        let magic = u16::from_le_bytes([opt[0], opt[1]]);
        let image_base = match magic {
            0x20b => u64::from_le_bytes(opt[24..32].try_into().unwrap()),
            0x10b => u32::from_le_bytes(opt[28..32].try_into().unwrap()) as u64,
            other => return Err(format!("unsupported optional-header magic {other:#x}")),
        };
        let mut sections = Vec::with_capacity(num_sections);
        for _ in 0..num_sections {
            let mut sh = [0u8; 40];
            f.read_exact(&mut sh)
                .map_err(|_| format!("truncated section table: {}", path.display()))?;
            let name_bytes = &sh[0..8];
            let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
            sections.push(Section {
                name,
                vsize: u32::from_le_bytes(sh[8..12].try_into().unwrap()),
                vaddr: u32::from_le_bytes(sh[12..16].try_into().unwrap()),
                rsize: u32::from_le_bytes(sh[16..20].try_into().unwrap()),
                roff: u32::from_le_bytes(sh[20..24].try_into().unwrap()),
                characteristics: u32::from_le_bytes(sh[36..40].try_into().unwrap()),
            });
        }
        Ok(Self {
            image_base,
            sections,
        })
    }

    pub fn rva_to_offset(&self, rva: u64) -> Result<u64, String> {
        let rva = u32::try_from(rva).map_err(|_| format!("RVA {rva:#x} out of range"))?;
        for s in &self.sections {
            let span = s.vsize.max(s.rsize);
            if s.vaddr <= rva && rva < s.vaddr.saturating_add(span) {
                let delta = rva - s.vaddr;
                if delta >= s.rsize {
                    return Err(format!(
                        "RVA {rva:#x} falls in uninitialised part of section {}",
                        s.name
                    ));
                }
                return Ok(s.roff as u64 + delta as u64);
            }
        }
        Err(format!("RVA {rva:#x} not inside any section"))
    }

    pub fn va_to_offset(&self, va: u64) -> Result<u64, String> {
        let rva = va
            .checked_sub(self.image_base)
            .ok_or_else(|| format!("VA {va:#x} below image base {:#x}", self.image_base))?;
        self.rva_to_offset(rva)
    }
}

fn read_head(path: &Path, offset: u64) -> Result<[u8; 16], String> {
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("cannot seek {}: {e}", path.display()))?;
    let mut head = [0u8; 16];
    f.read_exact(&mut head)
        .map_err(|_| format!("patch site at {offset:#x} is beyond end of file"))?;
    Ok(head)
}

pub fn classify(head: &[u8]) -> Gate {
    if head.len() >= ORIGINAL_PREFIX.len() && head[..ORIGINAL_PREFIX.len()] == ORIGINAL_PREFIX {
        return Gate::Original;
    }
    // A patched entry replaces only the first 3 bytes; the remaining prologue
    // bytes must still match so stray tiny functions are never classified.
    if head.len() >= ORIGINAL_PREFIX.len() && head[3..ORIGINAL_PREFIX.len()] == ORIGINAL_PREFIX[3..] {
        match &head[..3] {
            [0x31, 0xc0, 0xc3] => return Gate::Patched(0),
            [0xb0, 0x01, 0xc3] => return Gate::Patched(1),
            [0xb0, 0x02, 0xc3] => return Gate::Patched(2),
            _ => {}
        }
    }
    Gate::Unknown
}

fn signature_anchor(sig: &GateSignature) -> (usize, &'static [u8]) {
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut i = 0usize;
    while i < sig.bytes.len() {
        if sig.wildcards.contains(&(i as u16)) {
            i += 1;
            continue;
        }
        let start = i;
        while i < sig.bytes.len() && !sig.wildcards.contains(&(i as u16)) {
            i += 1;
        }
        if i - start > best_len {
            best_start = start;
            best_len = i - start;
        }
    }
    (best_start, &sig.bytes[best_start..best_start + best_len])
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

fn signature_matches(window: &[u8], sig: &GateSignature) -> bool {
    sig.bytes
        .iter()
        .enumerate()
        .all(|(i, &expected)| sig.wildcards.contains(&(i as u16)) || window[i] == expected)
}

fn find_signature_hits(chunk: &[u8], sig: &GateSignature, hits: &mut impl FnMut(usize)) {
    if chunk.len() < sig.bytes.len() {
        return;
    }
    let (anchor_pos, anchor) = signature_anchor(sig);
    let limit = chunk.len() - sig.bytes.len();
    let mut search = 0usize;
    while search <= limit + anchor_pos {
        let Some(found) = find_subslice(&chunk[search..], anchor) else {
            break;
        };
        let at = search + found;
        if at < anchor_pos {
            search = at + 1;
            continue;
        }
        let start = at - anchor_pos;
        if start > limit {
            break;
        }
        if signature_matches(&chunk[start..start + sig.bytes.len()], sig) {
            hits(start);
        }
        search = at + 1;
    }
}

/// Return candidate function entry VAs for one signature window across every
/// executable section, reading the image in bounded chunks.
fn signature_sites(exe: &Path, pe: &PEInfo, sig: &GateSignature) -> Result<Vec<u64>, String> {
    let mut file = File::open(exe).map_err(|e| format!("cannot open {}: {e}", exe.display()))?;
    let mut sites = BTreeSet::new();
    let overlap = sig.bytes.len().saturating_sub(1);
    let mut carry: Vec<u8> = Vec::new();
    let mut chunk: Vec<u8> = Vec::new();
    for section in pe.sections.iter().filter(|s| s.is_executable()) {
        let size = section.rsize as u64;
        if size == 0 {
            continue;
        }
        let mut cursor: u64 = 0;
        carry.clear();
        while cursor < size {
            let new_len = (size - cursor).min(SCAN_CHUNK_BYTES as u64) as usize;
            let carry_len = carry.len();
            chunk.clear();
            chunk.extend_from_slice(&carry);
            chunk.resize(carry_len + new_len, 0);
            file.seek(SeekFrom::Start(section.roff as u64 + cursor))
                .map_err(|e| format!("cannot seek {}: {e}", exe.display()))?;
            file.read_exact(&mut chunk[carry_len..])
                .map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
            let chunk_base = cursor - carry_len as u64;
            let mut hits = Vec::new();
            find_signature_hits(&chunk, sig, &mut |idx| hits.push(idx));
            for idx in hits {
                let Some(window_rel) = chunk_base.checked_add(idx as u64) else {
                    continue;
                };
                let Some(site_rel) = window_rel.checked_sub(sig.offset) else {
                    continue;
                };
                if site_rel >= size {
                    continue;
                }
                sites.insert(pe.image_base + section.vaddr as u64 + site_rel);
                if sites.len() > MAX_SIGNATURE_CANDIDATES {
                    return Ok(sites.into_iter().collect());
                }
            }
            cursor += new_len as u64;
            if cursor >= size {
                break;
            }
            let keep = overlap.min(chunk.len());
            carry.clear();
            carry.extend_from_slice(&chunk[chunk.len() - keep..]);
        }
    }
    Ok(sites.into_iter().collect())
}

fn read_gate_site(exe: &Path, pe: &PEInfo, va: u64) -> Result<(u64, [u8; 16]), String> {
    let off = pe.va_to_offset(va)?;
    let head = read_head(exe, off)?;
    Ok((off, head))
}

/// Find the startup-check entry: try each masked signature window, prefer a
/// unique classified (original/patched) candidate, then a unique unclassified
/// candidate, then fall back to the reference VA from the original build.
fn locate_gate_site(exe: &Path, pe: &PEInfo) -> Result<(u64, u64, [u8; 16]), String> {
    for sig in &GATE_SIGNATURES {
        let mut candidates = Vec::new();
        for va in signature_sites(exe, pe, sig)? {
            let (off, head) = read_gate_site(exe, pe, va)?;
            candidates.push((va, off, head));
        }
        if candidates.is_empty() {
            continue;
        }
        let known: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter(|(_, (_, _, head))| matches!(classify(head), Gate::Original | Gate::Patched(_)))
            .map(|(i, _)| i)
            .collect();
        if known.len() == 1 {
            let (va, off, head) = candidates[known[0]];
            return Ok((va, off, head));
        }
        if known.is_empty() && candidates.len() == 1 {
            let (va, off, head) = candidates[0];
            return Ok((va, off, head));
        }
        // Ambiguous for this window; try the next one.
    }
    if let Ok((off, head)) = read_gate_site(exe, pe, TARGET_VA) {
        if matches!(classify(&head), Gate::Original | Gate::Patched(_)) {
            return Ok((TARGET_VA, off, head));
        }
    }
    Err(format!("startup check signature not found in {}", exe.display()))
}

#[derive(Clone, Debug)]
pub struct PatchState {
    pub gate: Gate,
    pub gate_va: u64,
    pub gate_offset: u64,
    pub head: [u8; 16],
}

pub fn read_patch_state(exe: &Path) -> Result<PatchState, String> {
    if !platform::GATE_PATCH_SUPPORTED {
        platform::validate_client_file(exe)?;
        return Ok(PatchState {
            gate: Gate::Native,
            gate_va: 0,
            gate_offset: 0,
            head: [0u8; 16],
        });
    }
    let pe = PEInfo::from_file(exe)?;
    let (gate_va, gate_offset, head) = locate_gate_site(exe, &pe)?;
    Ok(PatchState {
        gate: classify(&head),
        gate_va,
        gate_offset,
        head,
    })
}

fn parse_version_key(name: &str) -> Vec<u64> {
    let mut parts = Vec::new();
    let mut current = String::new();
    for ch in name.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            parts.push(current.parse().unwrap_or(0));
            current.clear();
        }
    }
    if !current.is_empty() {
        parts.push(current.parse().unwrap_or(0));
    }
    parts
}

pub fn find_phoenix_exe(install_root: &Path) -> Result<PathBuf, String> {
    let rd = fs::read_dir(install_root).map_err(|e| {
        format!(
            "no phoenix-* install with {} under {} ({e})",
            platform::CLIENT_DISPLAY_NAME,
            install_root.display()
        )
    })?;
    let mut candidates: Vec<(Vec<u64>, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("phoenix-") {
            continue;
        }
        let exe = path.join(platform::CLIENT_REL_PATH);
        if exe.is_file() {
            candidates.push((parse_version_key(&name), exe));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.pop().map(|(_, p)| p).ok_or_else(|| {
        format!(
            "no phoenix-* install with {} under {}",
            platform::CLIENT_DISPLAY_NAME,
            install_root.display()
        )
    })
}

pub fn find_legacy_exe(install_root: &Path) -> Result<PathBuf, String> {
    let rd = fs::read_dir(install_root).map_err(|e| {
        format!(
            "no app-1.0.* install with {} under {} ({e})",
            platform::CLIENT_DISPLAY_NAME,
            install_root.display()
        )
    })?;
    let mut candidates: Vec<(Vec<u64>, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("app-1.0.") {
            continue;
        }
        let exe = path.join(platform::CLIENT_REL_PATH);
        if exe.is_file() {
            candidates.push((parse_version_key(&name), exe));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.pop().map(|(_, p)| p).ok_or_else(|| {
        format!(
            "no app-1.0.* install with {} under {}",
            platform::CLIENT_DISPLAY_NAME,
            install_root.display()
        )
    })
}

fn version_tag(exe: &Path) -> String {
    // The client executable sits inside the version directory on every
    // platform, but at different depths (macOS adds Contents/MacOS), so walk
    // ancestors until a versioned install directory shows up.
    for ancestor in exe.ancestors().skip(1) {
        let Some(name) = ancestor.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        if name.starts_with("phoenix-") || name.starts_with("app-1.0.") {
            return name;
        }
    }
    exe.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "phoenix".to_string())
}

pub fn backup_paths(env: &Env, exe: &Path) -> (PathBuf, PathBuf) {
    let dir = env.base_dir.join("backup").join(version_tag(exe));
    (dir.join("Discord.exe.orig"), dir.join("manifest.json"))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 8 * 1024 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(hex(&digest[..]))
}

fn json_string_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let q1 = rest.find('"')?;
    let rest = &rest[q1 + 1..];
    let q2 = rest.find('"')?;
    Some(rest[..q2].to_string())
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn read_manifest_sha(manifest_path: &Path) -> Option<String> {
    let text = fs::read_to_string(manifest_path).ok()?;
    json_string_field(&text, "sha256")
}

fn ensure_backup(
    env: &Env,
    exe: &Path,
    site_va: u64,
    head: &[u8; 16],
    lines: &mut Vec<String>,
    progress: &mut dyn FnMut(f32),
) -> Result<(PathBuf, Option<String>), String> {
    let (orig, manifest_path) = backup_paths(env, exe);
    if orig.is_file() {
        progress(1.0);
        return Ok((orig, read_manifest_sha(&manifest_path)));
    }
    if head[..ORIGINAL_PREFIX.len()] != ORIGINAL_PREFIX {
        return Err(format!(
            "refusing to create backup: bytes at {site_va:#x} are {}, expected original prologue {}",
            hex(head),
            hex(&ORIGINAL_PREFIX)
        ));
    }
    if let Some(dir) = orig.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    lines.push(format!(
        "[*] backing up {} -> {} (543 MB, one time)...",
        exe.display(),
        orig.display()
    ));
    progress(0.0);

    let streamed = (|| -> Result<(String, u64), String> {
        let mut src = File::open(exe).map_err(|e| format!("cannot back up executable: {e}"))?;
        let total = src.metadata().map(|m| m.len()).unwrap_or(0);
        let mut dst = File::create(&orig).map_err(|e| format!("cannot back up executable: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        let mut copied: u64 = 0;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("cannot back up executable: {e}"))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])
                .map_err(|e| format!("cannot back up executable: {e}"))?;
            hasher.update(&buf[..n]);
            copied += n as u64;
            if total > 0 {
                progress((copied as f64 / total as f64).min(1.0) as f32);
            }
        }
        dst.flush()
            .map_err(|e| format!("cannot back up executable: {e}"))?;
        let digest = hasher.finalize();
        Ok((hex(&digest), copied))
    })();

    let (digest, size) = match streamed {
        Ok(done) => done,
        Err(err) => {
            let _ = fs::remove_file(&orig);
            return Err(err);
        }
    };
    progress(1.0);

    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let manifest = format!(
        "{{\n  \"source\": \"{}\",\n  \"version\": \"{}\",\n  \"size\": {},\n  \"sha256\": \"{}\",\n  \"created_unix\": {}\n}}\n",
        json_escape(&exe.to_string_lossy()),
        json_escape(&version_tag(exe)),
        size,
        digest,
        created
    );
    if let Err(err) = fs::write(&manifest_path, manifest) {
        let _ = fs::remove_file(&orig);
        return Err(format!("cannot write manifest: {err}"));
    }
    lines.push(format!("[*] backup complete  sha256={}...", &digest[..16.min(digest.len())]));
    Ok((orig, Some(digest)))
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn patch_phoenix(env: &Env, lines: &mut Vec<String>) -> Result<(), String> {
    patch_phoenix_with_progress(env, lines, &mut |_, _| {})
}

/// Patch/verify the Phoenix startup check. Progress fractions are on the
/// overall launch scale (0.02..0.70) with short user-facing stage labels.
pub fn patch_phoenix_with_progress(
    env: &Env,
    lines: &mut Vec<String>,
    progress: &mut dyn FnMut(f32, String),
) -> Result<(), String> {
    progress(0.02, "Checking Phoenix files…".to_string());
    let exe = find_phoenix_exe(&env.install_root)?;
    if !platform::GATE_PATCH_SUPPORTED {
        platform::validate_client_file(&exe)?;
        progress(0.55, "Verifying client…".to_string());
        lines.push(format!(
            "[=] native client verified; no startup patch on {}",
            platform::PLATFORM_LABEL
        ));
        lines.push(format!(
            "[+] native client verified on {}",
            platform::PLATFORM_LABEL
        ));
        progress(0.70, "Client verified".to_string());
        return Ok(());
    }
    let state = read_patch_state(&exe)?;
    let off = state.gate_offset;
    let (orig, _manifest) = backup_paths(env, &exe);

    match state.gate {
        Gate::Unknown => {
            return Err(format!(
                "unexpected bytes at patch site: {} (refusing)",
                hex(&state.head[..8])
            ));
        }
        Gate::Patched(1) => {
            if !orig.is_file() {
                return Err(format!("already patched but backup is missing: {}", orig.display()));
            }
            progress(0.55, "Verifying patch…".to_string());
            lines.push("[=] startup check already returns 1; nothing to write".to_string());
        }
        Gate::Original => {
            if orig.is_file() {
                progress(0.25, "Using existing backup…".to_string());
                ensure_backup(env, &exe, state.gate_va, &state.head, lines, &mut |_| {})?;
            } else {
                ensure_backup(env, &exe, state.gate_va, &state.head, lines, &mut |fraction| {
                    let pct = (fraction * 100.0).round() as u32;
                    progress(
                        0.06 + 0.62 * fraction.clamp(0.0, 1.0),
                        format!("Backing up original client… {pct}%"),
                    );
                })?;
            }
            progress(0.68, "Applying patch…".to_string());
        }
        Gate::Patched(_) => {
            if !orig.is_file() {
                return Err(format!("already patched but backup is missing: {}", orig.display()));
            }
            progress(0.55, "Applying patch…".to_string());
        }
        Gate::Native => {
            // Non-Windows clients return before PE gate handling.
            return Err(format!(
                "native client on {} has no startup patch to apply",
                platform::PLATFORM_LABEL
            ));
        }
    }

    if !state.gate.is_ready() {
        let write_result = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().read(true).write(true).open(&exe)?;
            f.seek(SeekFrom::Start(off))?;
            f.write_all(&PATCH_RETURN_1)?;
            f.flush()?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let locked = err.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(err.raw_os_error(), Some(5) | Some(32));
            return Err(if locked {
                format!("cannot write {}: close Phoenix/Discord first, then retry", exe.display())
            } else {
                format!("cannot write {}: {err}", exe.display())
            });
        }
        lines.push(format!(
            "[+] patched startup check at VA {:#x} (file offset {off:#x})",
            state.gate_va
        ));
        lines.push(format!("[+] new bytes: {}  -> now returns 1", hex(&PATCH_RETURN_1)));
    }
    lines.push("[+] startup check verified: returns 1".to_string());
    lines.push(format!("[+] backup kept at: {}", orig.display()));
    progress(
        0.70,
        if state.gate.is_ready() {
            "Patch verified".to_string()
        } else {
            "Patch applied".to_string()
        },
    );
    Ok(())
}

pub fn enable_launcher(env: &Env, lines: &mut Vec<String>) -> Result<(), String> {
    let root = &env.install_root;
    let settings = root.join("launcher_settings.toml");
    let handoff = root.join("install-state").join("handoff.toml");
    let cfg_dir = env.base_dir.join("backup").join("config");

    if settings.is_file() {
        let bak = cfg_dir.join("launcher_settings.toml");
        if !bak.is_file() {
            fs::create_dir_all(&cfg_dir)
                .map_err(|e| format!("cannot create {}: {e}", cfg_dir.display()))?;
            fs::copy(&settings, &bak)
                .map_err(|e| format!("cannot back up launcher_settings.toml: {e}"))?;
            lines.push("[*] backed up launcher_settings.toml".to_string());
        }
    }
    if handoff.is_file() {
        let bak = cfg_dir.join("install-state_handoff.toml");
        if !bak.is_file() {
            fs::create_dir_all(&cfg_dir)
                .map_err(|e| format!("cannot create {}: {e}", cfg_dir.display()))?;
            fs::copy(&handoff, &bak)
                .map_err(|e| format!("cannot back up handoff.toml: {e}"))?;
        }
        fs::remove_file(&handoff)
            .map_err(|e| format!("cannot remove stale handoff.toml: {e}"))?;
        lines.push("[+] removed stale install-state/handoff.toml".to_string());
    }

    let current = fs::read_to_string(&settings).unwrap_or_default();
    if current.trim() == "distribution = \"phoenix\"" {
        lines.push("[=] launcher already set to phoenix".to_string());
    } else {
        fs::create_dir_all(root)
            .map_err(|e| format!("cannot create {}: {e}", root.display()))?;
        fs::write(&settings, b"distribution = \"phoenix\"\n")
            .map_err(|e| format!("cannot write {}: {e}", settings.display()))?;
        lines.push("[+] launcher_settings.toml -> distribution = \"phoenix\"".to_string());
    }
    Ok(())
}

pub fn restore_launcher(env: &Env, lines: &mut Vec<String>) -> Result<(), String> {
    let settings = env.install_root.join("launcher_settings.toml");
    let bak = env.base_dir.join("backup").join("config").join("launcher_settings.toml");
    let current = fs::read_to_string(&settings).unwrap_or_default();

    if bak.is_file() {
        let bak_text = fs::read_to_string(&bak).unwrap_or_default();
        if current.trim() == bak_text.trim() {
            lines.push("[=] launcher already set to original distribution".to_string());
        } else {
            fs::create_dir_all(&env.install_root)
                .map_err(|e| format!("cannot create {}: {e}", env.install_root.display()))?;
            fs::copy(&bak, &settings)
                .map_err(|e| format!("cannot restore launcher_settings.toml: {e}"))?;
            lines.push(format!(
                "[+] restored {} from backup",
                settings.display()
            ));
        }
    } else if current.trim() == "distribution = \"app\"" {
        lines.push("[=] launcher already set to legacy app".to_string());
    } else {
        fs::create_dir_all(&env.install_root)
            .map_err(|e| format!("cannot create {}: {e}", env.install_root.display()))?;
        fs::write(&settings, b"distribution = \"app\"\n")
            .map_err(|e| format!("cannot write {}: {e}", settings.display()))?;
        lines.push("[+] launcher_settings.toml -> distribution = \"app\"".to_string());
    }
    Ok(())
}

pub fn restore_original(env: &Env, lines: &mut Vec<String>) -> Result<(), String> {
    let exe = find_phoenix_exe(&env.install_root)?;
    if !platform::GATE_PATCH_SUPPORTED {
        platform::validate_client_file(&exe)?;
        lines.push("[=] client executable is already original; nothing to restore".to_string());
        return Ok(());
    }
    let state = read_patch_state(&exe)?;
    if state.gate == Gate::Original {
        lines.push("[=] client executable is already original; nothing to restore".to_string());
        return Ok(());
    }
    if session_running_exe(&exe) {
        return Err(close_phoenix_message());
    }
    let (orig, manifest_path) = backup_paths(env, &exe);
    if !orig.is_file() {
        return Err(format!("no backup found at {}", orig.display()));
    }
    let manifest_sha = read_manifest_sha(&manifest_path);
    lines.push(format!("[*] restoring original Discord.exe from {}", orig.display()));
    let tmp = exe.with_file_name("Discord.exe.restore-tmp");
    let _ = fs::remove_file(&tmp);
    if let Err(err) = fs::copy(&orig, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot copy backup into place: {err}"));
    }
    if let Err(err) = fs::rename(&tmp, &exe) {
        let _ = fs::remove_file(&tmp);
        let locked = err.kind() == std::io::ErrorKind::PermissionDenied
            || matches!(err.raw_os_error(), Some(5) | Some(32));
        return Err(if locked {
            format!("cannot replace {}: close Phoenix/Discord first, then retry", exe.display())
        } else {
            format!("cannot replace {}: {err}", exe.display())
        });
    }
    if let Some(expected) = manifest_sha {
        let digest = sha256_file(&exe)?;
        let ok = digest == expected;
        lines.push(format!(
            "[*] restored sha256={}... match={ok}",
            &digest[..16.min(digest.len())]
        ));
        if !ok {
            return Err("restored executable sha256 does not match manifest".to_string());
        }
    }
    lines.push("[+] original Discord.exe restored".to_string());
    Ok(())
}

pub struct OpOutcome {
    pub ok: bool,
    pub lines: Vec<String>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn switch_to_phoenix(env: &Env) -> OpOutcome {
    let mut lines = Vec::new();
    let mut ok = true;
    if let Err(err) = patch_phoenix(env, &mut lines) {
        lines.push(format!("[!] {err}"));
        ok = false;
    } else if let Err(err) = enable_launcher(env, &mut lines) {
        lines.push(format!("[!] launcher: {err}"));
        ok = false;
    }
    OpOutcome { ok, lines }
}

/// Provision the latest stable Phoenix first, then patch and point the
/// launcher at it. Progress covers the whole switch on a 0..1 scale.
#[cfg(test)]
fn switch_to_phoenix_with(
    env: &Env,
    manifest_url: &str,
    progress: &mut dyn FnMut(f32, String),
) -> OpOutcome {
    let mut lines = Vec::new();
    let mut ok = true;
    match ensure_latest_phoenix(env, manifest_url, &mut lines, &mut |fraction, text| {
        progress(0.50 * fraction.clamp(0.0, 1.0), text);
    }) {
        Err(err) => {
            lines.push(format!("[!] {err}"));
            ok = false;
        }
        Ok(_) => {
            let patched = patch_phoenix_with_progress(env, &mut lines, &mut |fraction, text| {
                let scaled = ((fraction - 0.02) / 0.68).clamp(0.0, 1.0);
                progress(0.52 + 0.38 * scaled, text);
            });
            if let Err(err) = patched {
                lines.push(format!("[!] {err}"));
                ok = false;
            } else if let Err(err) = enable_launcher(env, &mut lines) {
                lines.push(format!("[!] launcher: {err}"));
                ok = false;
            } else {
                progress(0.98, "Phoenix ready".to_string());
            }
        }
    }
    OpOutcome { ok, lines }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn switch_to_original(env: &Env) -> OpOutcome {
    let mut lines = Vec::new();
    let mut ok = true;
    if let Err(err) = restore_original(env, &mut lines) {
        lines.push(format!("[!] {err}"));
        ok = false;
    }
    if ok {
        if let Err(err) = restore_launcher(env, &mut lines) {
            lines.push(format!("[!] launcher: {err}"));
            ok = false;
        }
    }
    OpOutcome { ok, lines }
}

fn gate_description(gate: Gate) -> String {
    match gate {
        Gate::Original => "is still the original prologue".to_string(),
        Gate::Patched(v) => format!("returns {v}, expected 1"),
        Gate::Native => format!("is a native client on {}", platform::PLATFORM_LABEL),
        Gate::Unknown => "has unrecognized bytes".to_string(),
    }
}

/// Apply (or verify) the patch, repair launcher state, and confirm the client
/// is launch-ready. Progress fractions cover the overall launch pipeline.
fn prepare_phoenix_for_launch(
    env: &Env,
    lines: &mut Vec<String>,
    progress: &mut dyn FnMut(f32, String),
) -> Result<PathBuf, String> {
    patch_phoenix_with_progress(env, lines, progress)?;
    let exe = find_phoenix_exe(&env.install_root)?;
    progress(0.74, "Updating launcher…".to_string());
    enable_launcher(env, lines)?;
    progress(0.86, "Finalizing patch…".to_string());

    let state = read_patch_state(&exe)?;
    if !state.gate.is_ready() {
        return Err(format!(
            "patch verification failed: startup check {}",
            gate_description(state.gate)
        ));
    }
    let settings =
        fs::read_to_string(env.install_root.join("launcher_settings.toml")).unwrap_or_default();
    if !settings.contains("\"phoenix\"") {
        return Err("patch verification failed: launcher distribution is not phoenix".to_string());
    }
    if env.install_root.join("install-state").join("handoff.toml").is_file() {
        return Err("patch verification failed: stale handoff.toml is still present".to_string());
    }
    Ok(exe)
}

pub fn launch_phoenix(env: &Env, progress: &mut dyn FnMut(f32, String)) -> OpOutcome {
    launch_phoenix_with(env, PHOENIX_MANIFEST_URL, progress)
}

fn launch_phoenix_with(
    env: &Env,
    manifest_url: &str,
    progress: &mut dyn FnMut(f32, String),
) -> OpOutcome {
    let mut lines = Vec::new();
    if let Err(err) = ensure_latest_phoenix(env, manifest_url, &mut lines, &mut |fraction, text| {
        progress(0.36 * fraction.clamp(0.0, 1.0), text);
    }) {
        lines.push(format!("[!] {err}"));
        return OpOutcome { ok: false, lines };
    }
    let mut ok = true;
    match prepare_phoenix_for_launch(env, &mut lines, &mut |fraction, text| {
        let scaled = ((fraction - 0.02) / 0.84).clamp(0.0, 1.0);
        progress(0.38 + 0.50 * scaled, text);
    }) {
        Err(err) => {
            lines.push(format!("[!] {err}"));
            ok = false;
        }
        Ok(exe) => {
            progress(0.94, "Starting Phoenix…".to_string());
            match platform::spawn_detached(&exe) {
                Ok(pid) => {
                    lines.push(format!("[+] launched Phoenix detached (pid {pid})"));
                    progress(1.0, "Phoenix launched".to_string());
                }
                Err(err) => {
                    lines.push(format!("[!] launch failed: {err}"));
                    ok = false;
                }
            }
        }
    }
    OpOutcome { ok, lines }
}

/// Apply/verify the original client and launcher config, then start Legacy.
/// Progress fractions cover the overall launch pipeline.
pub fn launch_legacy(env: &Env, progress: &mut dyn FnMut(f32, String)) -> OpOutcome {
    launch_legacy_with(env, progress)
}

fn launch_legacy_with(env: &Env, progress: &mut dyn FnMut(f32, String)) -> OpOutcome {
    let mut lines = Vec::new();
    let mut ok = true;
    match prepare_legacy_for_launch(env, &mut lines, progress) {
        Err(err) => {
            lines.push(format!("[!] {err}"));
            ok = false;
        }
        Ok(exe) => {
            progress(0.94, "Starting Legacy…".to_string());
            match platform::spawn_detached(&exe) {
                Ok(pid) => {
                    lines.push(format!("[+] launched Legacy detached (pid {pid})"));
                    progress(1.0, "Legacy launched".to_string());
                }
                Err(err) => {
                    lines.push(format!("[!] launch legacy failed: {err}"));
                    ok = false;
                }
            }
        }
    }
    OpOutcome { ok, lines }
}

/// Restore the original Phoenix executable (if patched) and point the launcher
/// back at `app`, verifying both before Legacy is spawned.
fn prepare_legacy_for_launch(
    env: &Env,
    lines: &mut Vec<String>,
    progress: &mut dyn FnMut(f32, String),
) -> Result<PathBuf, String> {
    progress(0.05, "Checking Legacy files…".to_string());
    let legacy = find_legacy_exe(&env.install_root)?;
    let phoenix = find_phoenix_exe(&env.install_root)?;
    let state = read_patch_state(&phoenix)?;
    if !matches!(state.gate, Gate::Original | Gate::Native) {
        progress(0.25, "Restoring Legacy client…".to_string());
        restore_original(env, lines)?;
        progress(0.55, "Verifying Legacy client…".to_string());
        if !matches!(read_patch_state(&phoenix)?.gate, Gate::Original | Gate::Native) {
            return Err("restore verification failed: startup check is not original".to_string());
        }
    } else {
        progress(0.35, "Legacy client already original".to_string());
    }
    progress(0.70, "Updating launcher…".to_string());
    restore_launcher(env, lines)?;
    progress(0.86, "Finalizing launcher…".to_string());
    let settings =
        fs::read_to_string(env.install_root.join("launcher_settings.toml")).unwrap_or_default();
    if !settings.contains("\"app\"") {
        return Err("restore verification failed: launcher distribution is not app".to_string());
    }
    Ok(legacy)
}

// ---------------------------------------------------------------------------
// Process inspection (platform::scan_sessions)
// ---------------------------------------------------------------------------
pub fn session_running_exe(exe: &Path) -> bool {
    platform::scan_sessions()
        .phoenix
        .iter()
        .any(|(_, path, _)| platform::same_file_path(path, exe))
}

// ---------------------------------------------------------------------------
// Status snapshot for the GUI
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct Status {
    pub ok: bool,
    pub error: Option<String>,
    #[allow(dead_code)]
    pub exe: Option<PathBuf>,
    #[allow(dead_code)]
    pub build_name: String,
    #[allow(dead_code)]
    pub size_mb: f64,
    pub gate: Gate,
    #[allow(dead_code)]
    pub head_hex: String,
    #[allow(dead_code)]
    pub gate_offset: u64,
    pub backup_present: bool,
    #[allow(dead_code)]
    pub backup_sha: Option<String>,
    pub distribution_phoenix: bool,
    pub handoff_present: bool,
    pub session: SessionInfo,
}

fn empty_status(error: String, session: SessionInfo) -> Status {
    Status {
        ok: false,
        error: Some(error),
        exe: None,
        build_name: String::new(),
        size_mb: 0.0,
        gate: Gate::Unknown,
        head_hex: String::new(),
        gate_offset: 0,
        backup_present: false,
        backup_sha: None,
        distribution_phoenix: false,
        handoff_present: false,
        session,
    }
}

pub fn load_status(env: &Env) -> Status {
    let mut session = platform::scan_sessions();
    // Ignore Discord processes that belong to other install roots.
    session
        .phoenix
        .retain(|(_, path, _)| platform::path_under_root(path, &env.install_root));
    session
        .legacy
        .retain(|(_, path, _)| platform::path_under_root(path, &env.install_root));
    let exe = match find_phoenix_exe(&env.install_root) {
        Ok(p) => p,
        Err(err) => return empty_status(err, session),
    };
    let state = match read_patch_state(&exe) {
        Ok(s) => s,
        Err(err) => return empty_status(err, session),
    };
    let (orig, manifest) = backup_paths(env, &exe);
    let settings_text = fs::read_to_string(env.install_root.join("launcher_settings.toml")).unwrap_or_default();
    let handoff_present = env.install_root.join("install-state").join("handoff.toml").is_file();
    let build_name = version_tag(&exe);
    let size_mb = fs::metadata(&exe).map(|m| m.len() as f64 / (1024.0 * 1024.0)).unwrap_or(0.0);
    Status {
        ok: true,
        error: None,
        exe: Some(exe),
        build_name,
        size_mb,
        gate: state.gate,
        head_hex: hex(&state.head[..8]),
        gate_offset: state.gate_offset,
        backup_present: orig.is_file(),
        backup_sha: read_manifest_sha(&manifest),
        distribution_phoenix: settings_text.contains("\"phoenix\""),
        handoff_present,
        session,
    }
}

// ---------------------------------------------------------------------------
// External links / shell helpers
// ---------------------------------------------------------------------------
pub const DISCORD_URL: &str = "https://discord.gg/uQ6W2DamxP";

pub fn open_url(url: &str) -> Result<(), String> {
    platform::open_url(url)
}

// ---------------------------------------------------------------------------
// Phoenix auto-provisioning (stable manifest, verified download, safe unpack)
// ---------------------------------------------------------------------------
pub use crate::platform::PHOENIX_MANIFEST_URL;
const HTTP_USER_AGENT: &str = "Discord-Updater/1";
const MANIFEST_LIMIT_BYTES: u64 = 256 * 1024;
const DOWNLOAD_BUF_BYTES: usize = 256 * 1024;
const EXTRACT_BUF_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoenixManifest {
    pub version: Vec<u64>,
    pub version_text: String,
    pub size: u64,
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProvisionDecision {
    UpToDate { version: Vec<u64>, exe: PathBuf },
    Install { installed: Option<Vec<u64>> },
}

fn trusted_distro_url(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("http://127.0.0.1") {
        return rest.is_empty() || rest.starts_with(':') || rest.starts_with('/');
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    host == "discord.com"
        || host.ends_with(".discord.com")
        || host == "discordapp.net"
        || host.ends_with(".discordapp.net")
        || host == "discordapp.com"
        || host.ends_with(".discordapp.com")
}

pub fn parse_manifest(text: &str) -> Result<PhoenixManifest, String> {
    let root: Value =
        serde_json::from_str(text).map_err(|e| format!("phoenix manifest is not valid JSON: {e}"))?;
    let full = root
        .get("full")
        .ok_or_else(|| "phoenix manifest is missing full".to_string())?;
    let raw_version = full
        .get("host_version")
        .and_then(Value::as_array)
        .ok_or_else(|| "phoenix manifest is missing full.host_version".to_string())?;
    if raw_version.is_empty() {
        return Err("phoenix manifest full.host_version is empty".to_string());
    }
    let mut version = Vec::with_capacity(raw_version.len());
    for item in raw_version {
        let number = item
            .as_u64()
            .ok_or_else(|| "phoenix manifest full.host_version must contain integers".to_string())?;
        version.push(number);
    }
    let version_text = version
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let size = full
        .get("package_size")
        .and_then(Value::as_u64)
        .ok_or_else(|| "phoenix manifest is missing full.package_size".to_string())?;
    if size == 0 {
        return Err("phoenix manifest full.package_size is zero".to_string());
    }
    let sha256 = full
        .get("package_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "phoenix manifest is missing full.package_sha256".to_string())?
        .to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("phoenix manifest full.package_sha256 is not a sha256 digest".to_string());
    }
    let url = full
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "phoenix manifest is missing full.url".to_string())?
        .to_string();
    if !trusted_distro_url(&url) {
        return Err(format!(
            "phoenix manifest full.url is not a Discord distribution URL: {url}"
        ));
    }
    Ok(PhoenixManifest {
        version,
        version_text,
        size,
        sha256,
        url,
    })
}

pub fn compare_versions(a: &[u64], b: &[u64]) -> Ordering {
    let len = a.len().max(b.len());
    for index in 0..len {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

fn parse_dotted_version(text: &str) -> Vec<u64> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    for piece in text.split('.') {
        if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
            return Vec::new();
        }
        match piece.parse::<u64>() {
            Ok(number) => parts.push(number),
            Err(_) => return Vec::new(),
        }
    }
    parts
}

fn best_phoenix_install(install_root: &Path) -> Option<(Vec<u64>, PathBuf)> {
    let entries = fs::read_dir(install_root).ok()?;
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(version_text) = name.strip_prefix("phoenix-") else {
            continue;
        };
        let version = parse_dotted_version(version_text);
        if version.is_empty() {
            continue;
        }
        let exe = path.join(platform::CLIENT_REL_PATH);
        if !exe.is_file() {
            continue;
        }
        let replace = match &best {
            None => true,
            Some((current, _)) => compare_versions(&version, current) == Ordering::Greater,
        };
        if replace {
            best = Some((version, exe));
        }
    }
    best
}

pub fn provisioning_decision(install_root: &Path, manifest: &PhoenixManifest) -> ProvisionDecision {
    match best_phoenix_install(install_root) {
        Some((version, exe))
            if compare_versions(&version, &manifest.version) != Ordering::Less =>
        {
            ProvisionDecision::UpToDate { version, exe }
        }
        Some((version, _)) => ProvisionDecision::Install {
            installed: Some(version),
        },
        None => ProvisionDecision::Install { installed: None },
    }
}

fn phoenix_running_in(install_root: &Path) -> bool {
    platform::scan_sessions()
        .phoenix
        .iter()
        .any(|(_, path, _)| platform::path_under_root(path, install_root))
}

fn close_phoenix_message() -> String {
    format!(
        "close Phoenix first ({} is running)",
        platform::CLIENT_DISPLAY_NAME
    )
}

fn http_agent(
    global: Option<Duration>,
    connect_secs: u64,
    response_secs: u64,
    per_read_secs: Option<u64>,
) -> ureq::Agent {
    // ureq defaults to the Rustls provider and a bundled Mozilla root store.
    // This build compiles only native-tls (SChannel on Windows,
    // Security.framework on macOS, OpenSSL on Linux), and those backends
    // validate against the OS trust store, so select the provider and the
    // platform verifier explicitly.
    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .http_status_as_error(true)
        .tls_config(tls_config)
        .max_redirects(5)
        .timeout_global(global)
        .timeout_connect(Some(Duration::from_secs(connect_secs)))
        .timeout_recv_response(Some(Duration::from_secs(response_secs)))
        .timeout_per_read(per_read_secs.map(Duration::from_secs))
        .build()
        .new_agent()
}

fn fetch_manifest(url: &str) -> Result<String, String> {
    let agent = http_agent(Some(Duration::from_secs(30)), 15, 20, Some(20));
    let mut response = agent
        .get(url)
        .header("User-Agent", HTTP_USER_AGENT)
        .call()
        .map_err(|e| format!("manifest request failed: {e}"))?;
    response
        .body_mut()
        .with_config()
        .limit(MANIFEST_LIMIT_BYTES)
        .read_to_string()
        .map_err(|e| format!("manifest read failed: {e}"))
}

struct DownloadReceipt {
    size: u64,
    sha256: String,
}

fn download_to_file(
    url: &str,
    dest: &Path,
    expected_size: u64,
    progress: &mut dyn FnMut(f32),
) -> Result<DownloadReceipt, String> {
    let agent = http_agent(Some(Duration::from_secs(45 * 60)), 20, 30, Some(30));
    let mut response = agent
        .get(url)
        .header("User-Agent", HTTP_USER_AGENT)
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(|e| format!("download failed: {e}"))?;
    if let Some(announced) = response.body().content_length() {
        if announced != expected_size {
            return Err(format!(
                "download verification failed: server announced {announced} bytes, expected {expected_size}"
            ));
        }
    }
    let mut reader = response.body_mut().as_reader();
    let mut out = File::create(dest)
        .map_err(|e| format!("download failed: cannot create staging file: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; DOWNLOAD_BUF_BYTES];
    let mut total: u64 = 0;
    let mut last_percent: u32 = 0;
    progress(0.0);
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| format!("download failed: {e}"))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > expected_size {
            return Err(format!(
                "download failed: package exceeds expected size of {expected_size} bytes"
            ));
        }
        out.write_all(&buffer[..read])
            .map_err(|e| format!("download failed: cannot write staging file: {e}"))?;
        hasher.update(&buffer[..read]);
        let percent = ((total as u128 * 100) / expected_size as u128) as u32;
        if percent != last_percent {
            last_percent = percent;
            progress((total as f64 / expected_size as f64).clamp(0.0, 1.0) as f32);
        }
    }
    out.flush()
        .map_err(|e| format!("download failed: cannot flush staging file: {e}"))?;
    drop(out);
    let digest = hasher.finalize();
    Ok(DownloadReceipt {
        size: total,
        sha256: hex(&digest[..]),
    })
}

fn verify_download(receipt: &DownloadReceipt, manifest: &PhoenixManifest) -> Result<(), String> {
    if receipt.size != manifest.size {
        return Err(format!(
            "download verification failed: received {} bytes, expected {}",
            receipt.size, manifest.size
        ));
    }
    if !receipt.sha256.eq_ignore_ascii_case(&manifest.sha256) {
        return Err(format!(
            "download verification failed: sha256 mismatch (got {})",
            receipt.sha256
        ));
    }
    Ok(())
}

struct CountingReader<'a, R> {
    inner: R,
    read: u64,
    total: u64,
    last_permille: u32,
    progress: &'a mut dyn FnMut(f32),
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.read += read as u64;
        if self.total > 0 {
            let permille =
                ((self.read.min(self.total) as u128 * 1000) / self.total as u128) as u32;
            if permille != self.last_permille {
                self.last_permille = permille;
                (self.progress)(permille as f32 / 1000.0);
            }
        }
        Ok(read)
    }
}

/// Decompress the Brotli-compressed tar and unpack only the `files/` subtree
/// into `stage_dir`. Traversal paths, links, devices and ambiguous Windows
/// names are rejected before anything is written.
fn extract_distro(
    archive: &Path,
    stage_dir: &Path,
    progress: &mut dyn FnMut(f32),
) -> Result<(), String> {
    let file =
        File::open(archive).map_err(|e| format!("extract failed: cannot open archive: {e}"))?;
    let compressed_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let counting = CountingReader {
        inner: BufReader::with_capacity(EXTRACT_BUF_BYTES, file),
        read: 0,
        total: compressed_len,
        last_permille: 0,
        progress,
    };
    let decoder = brotli::Decompressor::new(counting, EXTRACT_BUF_BYTES);
    let mut tar = tar::Archive::new(decoder);
    let entries = tar
        .entries()
        .map_err(|e| format!("extract failed: cannot read archive entries: {e}"))?;
    let mut extracted_files = 0usize;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("extract failed: {e}"))?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| format!("extract failed: invalid entry path: {e}"))?
            .into_owned();
        let mut parts: Vec<String> = Vec::new();
        for component in raw_path.components() {
            match component {
                Component::Normal(name) => {
                    let Some(text) = name.to_str() else {
                        return Err("extract failed: archive contains a non-UTF-8 path".to_string());
                    };
                    if text.is_empty()
                        || text.contains(':')
                        || text.contains('\0')
                        || text.ends_with('.')
                        || text.ends_with(' ')
                    {
                        return Err(format!(
                            "extract failed: unsafe path in archive: {}",
                            raw_path.display()
                        ));
                    }
                    parts.push(text.to_string());
                }
                Component::CurDir => {}
                _ => {
                    return Err(format!(
                        "extract failed: unsafe path in archive: {}",
                        raw_path.display()
                    ));
                }
            }
        }
        if parts.first().map(String::as_str) != Some("files") {
            continue;
        }
        let relative: PathBuf = parts[1..].iter().collect();
        if relative.as_os_str().is_empty() {
            continue;
        }
        let dest = stage_dir.join(&relative);
        if entry_type.is_dir() {
            fs::create_dir_all(&dest)
                .map_err(|e| format!("extract failed: cannot create {}: {e}", dest.display()))?;
        } else if entry_type.is_file() {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("extract failed: cannot create {}: {e}", parent.display())
                })?;
            }
            entry
                .unpack(&dest)
                .map_err(|e| format!("extract failed: cannot write {}: {e}", dest.display()))?;
            extracted_files += 1;
        } else {
            return Err(format!(
                "extract failed: unsupported entry type in archive: {}",
                raw_path.display()
            ));
        }
    }
    if extracted_files == 0 {
        return Err("extract failed: archive contained no files/ payload".to_string());
    }
    platform::validate_client_payload(stage_dir)?;
    Ok(())
}

fn remove_file_if_present(path: &Path) {
    let _ = fs::remove_file(path);
}

fn remove_dir_if_present(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn is_locked_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(32))
}

fn upsert_toml_next(existing: &str, version: &str) -> String {
    let line = format!("next = \"{version}\"");
    let mut out: Vec<String> = Vec::new();
    let mut replaced = false;
    for current in existing.lines() {
        let trimmed = current.trim_start();
        if trimmed.starts_with("next") && trimmed.contains('=') {
            if !replaced {
                out.push(line.clone());
                replaced = true;
            }
            continue;
        }
        out.push(current.to_string());
    }
    if !replaced {
        out.insert(0, line);
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

fn update_install_state(env: &Env, version: &str, lines: &mut Vec<String>) {
    let state_dir = env.install_root.join("install-state");
    let pointer = state_dir.join("phoenix.toml");
    let current = fs::read_to_string(&pointer).unwrap_or_default();
    let desired = upsert_toml_next(&current, version);
    if desired.trim() == current.trim() {
        return;
    }
    if let Err(err) =
        fs::create_dir_all(&state_dir).and_then(|_| fs::write(&pointer, desired.as_bytes()))
    {
        lines.push(format!(
            "[=] note: could not update install-state/phoenix.toml ({err})"
        ));
    }
}

/// Fetch the stable Phoenix manifest and, when the local `phoenix-*` install is
/// missing or older, download, verify, unpack and atomically activate the
/// latest stable client. Returns `Ok(true)` when a new install was added.
pub fn ensure_latest_phoenix(
    env: &Env,
    manifest_url: &str,
    lines: &mut Vec<String>,
    progress: &mut dyn FnMut(f32, String),
) -> Result<bool, String> {
    ensure_latest_phoenix_with(
        env,
        manifest_url,
        &|root| phoenix_running_in(root),
        lines,
        progress,
    )
}

fn ensure_latest_phoenix_with(
    env: &Env,
    manifest_url: &str,
    is_running: &dyn Fn(&Path) -> bool,
    lines: &mut Vec<String>,
    progress: &mut dyn FnMut(f32, String),
) -> Result<bool, String> {
    progress(0.02, "Checking for Phoenix updates…".to_string());
    let text =
        fetch_manifest(manifest_url).map_err(|e| format!("update check failed: {e}"))?;
    let manifest = parse_manifest(&text).map_err(|e| format!("update check failed: {e}"))?;
    let updated = match provisioning_decision(&env.install_root, &manifest) {
        ProvisionDecision::UpToDate { version, .. } => {
            let tag = format!(
                "phoenix-{}",
                version
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(".")
            );
            lines.push(format!("[=] Phoenix up to date ({tag})"));
            progress(0.95, "Phoenix up to date".to_string());
            return Ok(false);
        }
        ProvisionDecision::Install { installed } => installed.is_some(),
    };
    if is_running(&env.install_root) {
        return Err(close_phoenix_message());
    }
    fs::create_dir_all(&env.install_root)
        .map_err(|e| format!("install failed: cannot create {}: {e}", env.install_root.display()))?;

    let version_tag = format!("phoenix-{}", manifest.version_text);
    let target = env.install_root.join(&version_tag);
    let part = env.install_root.join(format!(".phoenix-patcher-{version_tag}.part"));
    let distro = env.install_root.join(format!(".phoenix-patcher-{version_tag}.distro"));
    let stage = env.install_root.join(format!(".phoenix-patcher-{version_tag}.stage"));

    let result = (|| -> Result<(), String> {
        remove_file_if_present(&part);
        remove_file_if_present(&distro);
        remove_dir_if_present(&stage);

        let receipt = download_to_file(&manifest.url, &part, manifest.size, &mut |fraction| {
            let percent = (fraction * 100.0).round() as u32;
            progress(
                0.04 + 0.62 * fraction.clamp(0.0, 1.0),
                format!("Downloading Phoenix {}… {percent}%", manifest.version_text),
            );
        })?;
        progress(0.67, "Verifying Phoenix download…".to_string());
        verify_download(&receipt, &manifest)?;
        fs::rename(&part, &distro)
            .map_err(|e| format!("install failed: cannot stage archive: {e}"))?;

        progress(0.70, "Extracting Phoenix…".to_string());
        fs::create_dir_all(&stage)
            .map_err(|e| format!("extract failed: cannot create staging directory: {e}"))?;
        extract_distro(&distro, &stage, &mut |fraction| {
            let percent = (fraction * 100.0).round() as u32;
            progress(
                0.70 + 0.24 * fraction.clamp(0.0, 1.0),
                format!("Extracting Phoenix… {percent}%"),
            );
        })?;

        progress(0.95, "Installing Phoenix…".to_string());
        if target.exists() {
            remove_dir_if_present(&target);
            if target.exists() {
                return Err(format!(
                    "install failed: cannot replace existing {}",
                    target.display()
                ));
            }
        }
        if let Err(err) = fs::rename(&stage, &target) {
            return Err(if is_locked_error(&err) {
                close_phoenix_message()
            } else {
                format!("install failed: cannot finalize {}: {err}", target.display())
            });
        }
        update_install_state(env, &manifest.version_text, lines);
        Ok(())
    })();

    remove_file_if_present(&part);
    remove_file_if_present(&distro);
    remove_dir_if_present(&stage);
    result?;

    lines.push(format!(
        "[+] {} phoenix-{}",
        if updated { "updated" } else { "installed" },
        manifest.version_text
    ));
    progress(1.0, format!("Phoenix {} installed", manifest.version_text));
    Ok(true)
}

/// Turn raw backend failure strings into short, actionable notices.
pub fn friendly_error(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("close phoenix") || lower.contains("discord.exe is running") {
        "Close Phoenix, then try again".to_string()
    } else if lower.contains("cannot back up") || lower.contains("cannot write manifest") {
        "Backup failed — check disk space".to_string()
    } else if lower.contains("not enough space") || lower.contains("disk full") {
        "Not enough disk space".to_string()
    } else if lower.contains("update check failed") {
        "Could not check for Phoenix updates".to_string()
    } else if lower.contains("download verification failed") {
        "Phoenix download failed verification".to_string()
    } else if lower.contains("download failed") {
        "Could not download Phoenix".to_string()
    } else if lower.contains("extract failed") {
        "Could not extract Phoenix".to_string()
    } else if lower.contains("install failed") {
        "Could not install Phoenix".to_string()
    } else if lower.contains("no phoenix-") {
        "Phoenix install not found".to_string()
    } else if lower.contains("no app-1.0.") {
        "Legacy install not found".to_string()
    } else if lower.contains("launch legacy failed") {
        "Could not launch Legacy".to_string()
    } else if lower.contains("unexpected bytes") || lower.contains("signature not found") {
        "Unrecognized client version".to_string()
    } else if lower.contains("no backup found") {
        "Backup missing — cannot restore".to_string()
    } else if lower.contains("backup is missing") || lower.contains("backup missing") {
        "Backup missing".to_string()
    } else if lower.contains("cannot replace") || lower.contains("cannot write") {
        if lower.contains("close") || lower.contains("denied") {
            "Close Phoenix, then try again".to_string()
        } else {
            "Write failed — check install access".to_string()
        }
    } else if lower.contains("sha256 does not match") {
        "Restore verification failed".to_string()
    } else if lower.contains("patch verification failed") {
        "Patch verification failed".to_string()
    } else if lower.contains("launch failed") {
        "Could not launch Phoenix".to_string()
    } else if lower.contains("cannot read") || lower.contains("cannot open") {
        "Client could not be read".to_string()
    } else {
        raw.trim().to_string()
    }
}

// ---------------------------------------------------------------------------
// Tests (synthetic PE on Windows, synthetic native clients elsewhere;
// self-contained in a temp directory)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    // Reconstructed body of the reference startup-check function from offset
    // 16 through the final byte (446 bytes total).
    const GATE_TAIL: [u8; 430] = [
        0xb0, 0x02, 0x83, 0xb9, 0x70, 0x38, 0x00, 0x00, 0x02, 0x0f, 0x84, 0x6c, 0x01, 0x00, 0x00, 0x48,
        0x89, 0xcf, 0x48, 0x83, 0xb9, 0xe0, 0xbb, 0x00, 0x00, 0xff, 0x0f, 0x84, 0x5b, 0x01, 0x00, 0x00,
        0x80, 0xbf, 0x45, 0x0d, 0x00, 0x00, 0x00, 0x0f, 0x85, 0x4e, 0x01, 0x00, 0x00, 0x80, 0xbf, 0x20,
        0x20, 0x00, 0x00, 0x01, 0x0f, 0x85, 0x41, 0x01, 0x00, 0x00, 0x44, 0x8a, 0xaf, 0x26, 0xc4, 0x00,
        0x00, 0x48, 0x8d, 0x05, 0xd4, 0xc7, 0xef, 0x08, 0x4c, 0x8d, 0x3d, 0x15, 0xc7, 0xef, 0x08, 0x45,
        0x84, 0xed, 0x4c, 0x89, 0xfe, 0x48, 0x0f, 0x45, 0xf0, 0x48, 0x8d, 0x05, 0x44, 0xc7, 0xef, 0x08,
        0x4c, 0x8d, 0x25, 0x85, 0xc6, 0xef, 0x08, 0x4c, 0x89, 0xe3, 0x48, 0x0f, 0x45, 0xd8, 0x4c, 0x8d,
        0x74, 0x24, 0x28, 0x4c, 0x89, 0xf1, 0x48, 0x89, 0xfa, 0x49, 0x89, 0xd8, 0xe8, 0x54, 0x1c, 0xfa,
        0xff, 0x40, 0xb5, 0x02, 0x41, 0x83, 0x3e, 0x02, 0x74, 0x4a, 0x48, 0x8b, 0x44, 0x24, 0x48, 0x4c,
        0x8d, 0x44, 0x24, 0x20, 0x49, 0x89, 0x00, 0x48, 0x8d, 0x0d, 0x76, 0x83, 0xef, 0x08, 0xba, 0x01,
        0x00, 0x00, 0x00, 0xe8, 0xb1, 0x8a, 0xc0, 0xff, 0x48, 0x85, 0xc0, 0x74, 0x14, 0x45, 0x84, 0xed,
        0x48, 0x8d, 0x05, 0xed, 0xc6, 0xef, 0x08, 0x4c, 0x0f, 0x45, 0xe0, 0x49, 0x83, 0xc4, 0x38, 0xeb,
        0x0f, 0x48, 0x89, 0xd1, 0x48, 0x85, 0xd2, 0x0f, 0x85, 0xbf, 0x00, 0x00, 0x00, 0x4c, 0x8b, 0x23,
        0x41, 0x8a, 0x2c, 0x24, 0x48, 0x8d, 0x5c, 0x24, 0x28, 0x48, 0x89, 0xd9, 0x48, 0x89, 0xfa, 0x49,
        0x89, 0xf0, 0xe8, 0x87, 0x1b, 0xfa, 0xff, 0x83, 0x3b, 0x02, 0x75, 0x0d, 0xb0, 0x02, 0x40, 0x80,
        0xfd, 0x02, 0x75, 0x77, 0xe9, 0x82, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x44, 0x24, 0x48, 0x48, 0x8d,
        0x15, 0xff, 0xc6, 0xef, 0x08, 0x48, 0x8d, 0x0d, 0x48, 0xc6, 0xef, 0x08, 0x45, 0x84, 0xed, 0x48,
        0x0f, 0x45, 0xca, 0x41, 0x0f, 0xb6, 0xfd, 0x48, 0x83, 0xcf, 0x02, 0x4c, 0x8d, 0x44, 0x24, 0x20,
        0x49, 0x89, 0x00, 0x48, 0x89, 0xfa, 0xe8, 0x2e, 0x8a, 0xc0, 0xff, 0x48, 0x85, 0xc0, 0x74, 0x14,
        0x45, 0x84, 0xed, 0x48, 0x8d, 0x05, 0xe2, 0xc6, 0xef, 0x08, 0x4c, 0x0f, 0x45, 0xf8, 0x49, 0x83,
        0xc7, 0x38, 0xeb, 0x0b, 0x48, 0x39, 0xfa, 0x73, 0x51, 0x48, 0x03, 0x16, 0x49, 0x89, 0xd7, 0x31,
        0xc9, 0x41, 0x80, 0x3f, 0x01, 0x0f, 0x94, 0xc1, 0x40, 0x80, 0xfd, 0x02, 0x40, 0x0f, 0xb6, 0xed,
        0x0f, 0x44, 0xe9, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x45, 0xc1, 0x89, 0xe9, 0x40, 0x08, 0xc5,
        0x3c, 0x02, 0xb0, 0x02, 0x75, 0xf5, 0x80, 0xe1, 0x01, 0x89, 0xc8, 0x48, 0x83, 0xc4, 0x78, 0x5b,
        0x5d, 0x5f, 0x5e, 0x41, 0x5c, 0x41, 0x5d, 0x41, 0x5e, 0x41, 0x5f, 0xc3, 0x4c, 0x8d, 0x05, 0xf1,
        0xb1, 0xf1, 0x08, 0xba, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x0d, 0x4c, 0x8d, 0x05, 0xe3, 0xb1, 0xf1,
        0x08, 0x48, 0x89, 0xd1, 0x48, 0x89, 0xfa, 0xe8, 0x88, 0x44, 0x60, 0x03, 0x0f, 0x0b,
    ];

    const GATE_LEN: usize = ORIGINAL_PREFIX.len() + GATE_TAIL.len();

    #[cfg(target_os = "windows")]
    fn synthetic_pe() -> Vec<u8> {
        // Choose image base so TARGET_VA maps to RVA 0x426C.
        let image_base: u64 = TARGET_VA - 0x426C;
        let opt_size: usize = 240;
        let mut file = vec![0u8; 0x1400];
        file[0..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        let pe = 0x40usize;
        file[pe..pe + 4].copy_from_slice(b"PE\0\0");
        file[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        file[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        file[pe + 20..pe + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt = pe + 24;
        file[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        file[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        let sh = opt + opt_size;
        file[sh..sh + 5].copy_from_slice(b".text");
        file[sh + 8..sh + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        file[sh + 12..sh + 16].copy_from_slice(&0x4000u32.to_le_bytes());
        file[sh + 16..sh + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        file[sh + 20..sh + 24].copy_from_slice(&0x400u32.to_le_bytes());
        file[sh + 36..sh + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        let off = 0x400 + (0x426C - 0x4000);
        file[off..off + ORIGINAL_PREFIX.len()].copy_from_slice(&ORIGINAL_PREFIX);
        file[off + ORIGINAL_PREFIX.len()..off + GATE_LEN].copy_from_slice(&GATE_TAIL);
        file
    }

    /// Location of the client executable inside an install directory.
    fn client_path(dir: &Path) -> PathBuf {
        dir.join(platform::CLIENT_REL_PATH)
    }

    /// Write raw bytes at the platform client path, creating the parent tree
    /// (macOS nests the binary under `Discord.app/Contents/MacOS`).
    fn write_client_file(dir: &Path, bytes: &[u8]) {
        let client = client_path(dir);
        if let Some(parent) = client.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&client, bytes).unwrap();
    }

    /// Write a platform-valid native client tree at `dir`. The marker bytes
    /// are appended after the required magic so callers can tell fixtures apart.
    #[cfg(unix)]
    fn create_native_client(dir: &Path, marker: &[u8]) {
        let client = client_path(dir);
        fs::create_dir_all(client.parent().unwrap()).unwrap();
        #[cfg(target_os = "macos")]
        {
            let mut bytes = vec![0xCF, 0xFA, 0xED, 0xFE];
            bytes.extend_from_slice(marker);
            fs::write(&client, bytes).unwrap();
        }
        #[cfg(target_os = "linux")]
        {
            let mut launcher = b"#!/bin/sh\n".to_vec();
            launcher.extend_from_slice(marker);
            fs::write(&client, launcher).unwrap();
            let bin_dir = dir.join("bin");
            fs::create_dir_all(&bin_dir).unwrap();
            let mut elf = b"\x7fELF".to_vec();
            elf.extend_from_slice(marker);
            fs::write(bin_dir.join("discord-phoenix"), elf).unwrap();
        }
        let _ = marker;
    }

    fn setup() -> (PathBuf, Env, PathBuf) {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "phoenix_control_test_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&root);
        let install_root = root.join("Discord");
        let exe_dir = install_root.join("phoenix-9.9.9");
        #[cfg(target_os = "windows")]
        let exe = {
            fs::create_dir_all(&exe_dir).unwrap();
            let exe = exe_dir.join("Discord.exe");
            fs::write(&exe, synthetic_pe()).unwrap();
            exe
        };
        #[cfg(unix)]
        let exe = {
            create_native_client(&exe_dir, b"phoenix-9.9.9");
            client_path(&exe_dir)
        };
        fs::create_dir_all(&install_root).unwrap();
        fs::write(install_root.join("launcher_settings.toml"), "distribution = \"app\"\n").unwrap();
        fs::create_dir_all(install_root.join("install-state")).unwrap();
        fs::write(install_root.join("install-state").join("handoff.toml"), "stale\n").unwrap();
        let env = Env {
            base_dir: root.join("app"),
            install_root,
        };
        (root, env, exe)
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn pe_roundtrip_and_state() {
        let (root, env, exe) = setup();
        assert_eq!(find_phoenix_exe(&env.install_root).unwrap(), exe);
        let pe = PEInfo::from_file(&exe).unwrap();
        assert_eq!(pe.va_to_offset(TARGET_VA).unwrap(), 0x66c);
        let state = read_patch_state(&exe).unwrap();
        assert_eq!(state.gate, Gate::Original);
        assert_eq!(state.gate_va, TARGET_VA);
        assert_eq!(state.gate_offset, 0x66c);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn relocated_gate_found_by_signature() {
        let (root, env, exe) = setup();
        let image_base = TARGET_VA - 0x426C;
        let moved_rva: u64 = 0x4500;
        let moved_va = image_base + moved_rva;
        let moved_off = 0x400 + (moved_rva - 0x4000);

        // Move the full body, blank the legacy site, and flip every wildcarded
        // displacement byte to prove masked signatures still find it.
        let mut file = fs::read(&exe).unwrap();
        let legacy_off = 0x66c;
        file[legacy_off..legacy_off + GATE_LEN].fill(0);
        let mut gate = Vec::with_capacity(GATE_LEN);
        gate.extend_from_slice(&ORIGINAL_PREFIX);
        gate.extend_from_slice(&GATE_TAIL);
        let mut wildcard_positions = BTreeSet::new();
        for sig in &GATE_SIGNATURES {
            for &w in sig.wildcards {
                wildcard_positions.insert(sig.offset as usize + w as usize);
            }
        }
        for pos in wildcard_positions {
            gate[pos] ^= 0x5a;
        }
        file[moved_off as usize..moved_off as usize + GATE_LEN].copy_from_slice(&gate);
        fs::write(&exe, file).unwrap();

        let state = read_patch_state(&exe).unwrap();
        assert_eq!(state.gate, Gate::Original);
        assert_eq!(state.gate_va, moved_va);
        assert_eq!(state.gate_offset, moved_off);

        let original_sha = sha256_file(&exe).unwrap();
        let out = switch_to_phoenix(&env);
        assert!(out.ok, "lines: {:?}", out.lines);
        assert!(
            out.lines
                .iter()
                .any(|l| l.contains(&format!("patched startup check at VA {moved_va:#x}"))),
            "lines: {:?}",
            out.lines
        );
        let state = read_patch_state(&exe).unwrap();
        assert_eq!(state.gate, Gate::Patched(1));
        assert_eq!(state.gate_va, moved_va);
        assert_eq!(state.gate_offset, moved_off);
        let (orig, manifest) = backup_paths(&env, &exe);
        assert!(orig.is_file());
        assert_eq!(read_manifest_sha(&manifest).unwrap(), original_sha);

        let back = switch_to_original(&env);
        assert!(back.ok, "lines: {:?}", back.lines);
        assert_eq!(sha256_file(&exe).unwrap(), original_sha);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Original);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn legacy_target_va_fallback_without_signatures() {
        let (root, env, exe) = setup();
        let legacy_off = 0x66c;
        let mut file = fs::read(&exe).unwrap();
        // Keep only the original prologue at the reference VA so every
        // signature window is gone.
        file[legacy_off + ORIGINAL_PREFIX.len()..legacy_off + GATE_LEN].fill(0);
        fs::write(&exe, file).unwrap();

        let state = read_patch_state(&exe).unwrap();
        assert_eq!(state.gate, Gate::Original);
        assert_eq!(state.gate_va, TARGET_VA);
        let out = switch_to_phoenix(&env);
        assert!(out.ok, "lines: {:?}", out.lines);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn missing_signature_and_unknown_legacy_refused() {
        let (root, env, exe) = setup();
        let legacy_off = 0x66c;
        let mut file = fs::read(&exe).unwrap();
        file[legacy_off..legacy_off + GATE_LEN].fill(0x90);
        fs::write(&exe, file).unwrap();

        let err = read_patch_state(&exe).unwrap_err();
        assert!(err.contains("signature not found"), "{err}");
        assert_eq!(friendly_error(&err), "Unrecognized client version");
        let out = switch_to_phoenix(&env);
        assert!(!out.ok);
        assert_eq!(friendly_error(&out.lines.join("\n")), "Unrecognized client version");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn switch_phoenix_original_roundtrip() {
        let (root, env, exe) = setup();
        let original_sha = sha256_file(&exe).unwrap();

        // Phoenix: patch + backup + launcher + remove handoff
        let out = switch_to_phoenix(&env);
        assert!(out.ok, "lines: {:?}", out.lines);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));
        let (orig, manifest) = backup_paths(&env, &exe);
        assert!(orig.is_file());
        assert_eq!(read_manifest_sha(&manifest).unwrap(), original_sha);
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("phoenix"));
        assert!(!env.install_root.join("install-state").join("handoff.toml").exists());
        // config backups created for the original values
        assert!(env.base_dir.join("backup").join("config").join("launcher_settings.toml").is_file());
        assert!(env.base_dir.join("backup").join("config").join("install-state_handoff.toml").is_file());

        // Idempotent second switch.
        let out2 = switch_to_phoenix(&env);
        assert!(out2.ok, "lines: {:?}", out2.lines);
        assert!(out2.lines.iter().any(|l| l.contains("already returns 1")));
        assert!(out2.lines.iter().any(|l| l.contains("already set to phoenix")));

        // Original: restore exe (sha verified) and launcher backup.
        let out3 = switch_to_original(&env);
        assert!(out3.ok, "lines: {:?}", out3.lines);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Original);
        assert_eq!(sha256_file(&exe).unwrap(), original_sha);
        assert_eq!(
            fs::read_to_string(env.install_root.join("launcher_settings.toml")).unwrap(),
            "distribution = \"app\"\n"
        );

        // Idempotent second original switch.
        let out4 = switch_to_original(&env);
        assert!(out4.ok, "lines: {:?}", out4.lines);
        assert!(out4.lines.iter().any(|l| l.contains("already original")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn works_without_config_backup() {
        let (root, env, exe) = setup();
        // No prior backup/config dir: enable must create the config backup itself.
        // Remove the seed backup that setup() created by switching directly.
        let out = switch_to_phoenix(&env);
        assert!(out.ok, "lines: {:?}", out.lines);
        assert!(env.base_dir.join("backup").join("config").join("launcher_settings.toml").is_file());
        assert_eq!(
            fs::read_to_string(env.base_dir.join("backup").join("config").join("launcher_settings.toml")).unwrap(),
            "distribution = \"app\"\n"
        );
        let _ = exe;
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn status_and_switch() {
        let (root, env, _exe) = setup();
        let status = load_status(&env);
        assert!(status.ok, "{:?}", status.error);
        assert_eq!(status.gate, Gate::Original);
        assert!(!status.backup_present);
        assert!(!status.distribution_phoenix);
        assert!(status.handoff_present);
        assert_eq!(status.build_name, "phoenix-9.9.9");

        let out = switch_to_phoenix(&env);
        assert!(out.ok, "{:?}", out.lines);
        let status = load_status(&env);
        assert_eq!(status.gate, Gate::Patched(1));
        assert!(status.backup_present);
        assert!(status.distribution_phoenix);
        assert!(!status.handoff_present);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn unknown_bytes_refused() {
        let (root, env, exe) = setup();
        // Corrupt the patch site.
        let mut f = OpenOptions::new().write(true).open(&exe).unwrap();
        f.seek(SeekFrom::Start(0x66c)).unwrap();
        f.write_all(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
        drop(f);
        let state = read_patch_state(&exe).unwrap();
        assert_eq!(state.gate, Gate::Unknown);
        let out = switch_to_phoenix(&env);
        assert!(!out.ok);
        assert!(out.lines.iter().any(|l| l.contains("unexpected bytes")));
        assert_eq!(friendly_error(&out.lines.join("\n")), "Unrecognized client version");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn friendly_error_mapping() {
        assert_eq!(
            friendly_error("close Phoenix first (Discord.exe is running)"),
            "Close Phoenix, then try again"
        );
        assert_eq!(
            friendly_error("no phoenix-* install with Discord.exe under C:\\x"),
            "Phoenix install not found"
        );
        assert_eq!(
            friendly_error("unexpected bytes at patch site: deadbeef (refusing)"),
            "Unrecognized client version"
        );
        assert_eq!(
            friendly_error("no backup found at C:\\x\\Discord.exe.orig"),
            "Backup missing — cannot restore"
        );
        assert_eq!(
            friendly_error("already patched but backup is missing: C:\\x\\Discord.exe.orig"),
            "Backup missing"
        );
        assert_eq!(
            friendly_error("cannot replace C:\\x\\Discord.exe: close Phoenix/Discord first, then retry"),
            "Close Phoenix, then try again"
        );
        assert_eq!(
            friendly_error("cannot write C:\\x\\Discord.exe: Access is denied. (os error 5)"),
            "Close Phoenix, then try again"
        );
        assert_eq!(
            friendly_error("no app-1.0.* install with Discord.exe under C:\\x"),
            "Legacy install not found"
        );
        assert_eq!(
            friendly_error("launch legacy failed: The system cannot find the file specified. (os error 2)"),
            "Could not launch Legacy"
        );
        assert_eq!(
            friendly_error("launch failed: Access is denied. (os error 5)"),
            "Could not launch Phoenix"
        );
        assert_eq!(
            friendly_error("patch verification failed: startup check returns 0, expected 1"),
            "Patch verification failed"
        );
        assert_eq!(
            friendly_error("cannot back up executable: There is not enough space on the disk."),
            "Backup failed — check disk space"
        );
    }

    fn progress_stages(events: &[(f32, String)]) -> Vec<String> {
        let mut stages: Vec<String> = Vec::new();
        for (_, text) in events {
            let stage = text.split('…').next().unwrap_or(text).trim().to_string();
            if stages.last() != Some(&stage) {
                stages.push(stage);
            }
        }
        stages
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn launch_prep_legacy_restores_client_and_launcher() {
        let (root, env, exe) = setup();
        let original_sha = sha256_file(&exe).unwrap();
        let legacy_dir = env.install_root.join("app-1.0.9275");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_exe = legacy_dir.join("Discord.exe");
        fs::write(&legacy_exe, b"MZ legacy stub").unwrap();
        let switched = switch_to_phoenix(&env);
        assert!(switched.ok, "lines: {:?}", switched.lines);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));

        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        let prepared = prepare_legacy_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(prepared, legacy_exe);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Original);
        assert_eq!(sha256_file(&exe).unwrap(), original_sha);
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("\"app\""));
        assert!(events.windows(2).all(|w| w[1].0 >= w[0].0), "events: {events:?}");
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Legacy files",
                "Restoring Legacy client",
                "Verifying Legacy client",
                "Updating launcher",
                "Finalizing launcher",
            ]
        );
        assert_eq!(events.first().unwrap().0, 0.05);
        assert_eq!(events.last().unwrap().0, 0.86);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn launch_prep_patches_original_with_progress() {
        let (root, env, exe) = setup();
        let original_sha = sha256_file(&exe).unwrap();
        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        let prepared = prepare_phoenix_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(prepared, exe);
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));
        let (orig, manifest) = backup_paths(&env, &exe);
        assert!(orig.is_file());
        assert_eq!(read_manifest_sha(&manifest).unwrap(), original_sha);
        assert_eq!(
            fs::metadata(&orig).unwrap().len(),
            fs::metadata(&exe).unwrap().len()
        );
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("phoenix"));
        assert!(!env.install_root.join("install-state").join("handoff.toml").exists());
        assert!(lines.iter().any(|l| l.contains("startup check verified: returns 1")));

        assert!(events.len() >= 4, "events: {events:?}");
        assert!(events.windows(2).all(|w| w[1].0 >= w[0].0), "events: {events:?}");
        assert_eq!(events.first().unwrap().0, 0.02);
        assert_eq!(events.last().unwrap().0, 0.86);
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Phoenix files",
                "Backing up original client",
                "Applying patch",
                "Patch applied",
                "Updating launcher",
                "Finalizing patch",
            ]
        );
        assert!(events
            .iter()
            .any(|(_, t)| t.starts_with("Backing up original client… 0%")));
        assert!(events
            .iter()
            .any(|(_, t)| t.starts_with("Backing up original client… 100%")));
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn launch_prep_is_idempotent_and_verifies_patched_client() {
        let (root, env, exe) = setup();
        let first = switch_to_phoenix(&env);
        assert!(first.ok, "lines: {:?}", first.lines);

        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        let prepared = prepare_phoenix_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(prepared, exe);
        assert!(lines.iter().any(|l| l.contains("already returns 1")));
        assert!(lines.iter().any(|l| l.contains("already set to phoenix")));
        assert!(lines.iter().any(|l| l.contains("startup check verified: returns 1")));
        assert!(events.windows(2).all(|w| w[1].0 >= w[0].0), "events: {events:?}");
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Phoenix files",
                "Verifying patch",
                "Patch verified",
                "Updating launcher",
                "Finalizing patch",
            ]
        );
        assert_eq!(events.last().unwrap().0, 0.86);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn launch_prep_repairs_incomplete_patch_and_launcher() {
        let (root, env, exe) = setup();
        let first = switch_to_phoenix(&env);
        assert!(first.ok, "lines: {:?}", first.lines);

        // Downgrade the gate to Patched(2), break the launcher, leave a stale handoff.
        {
            let mut f = OpenOptions::new().write(true).open(&exe).unwrap();
            f.seek(SeekFrom::Start(0x66c)).unwrap();
            f.write_all(&[0xb0, 0x02, 0xc3]).unwrap();
        }
        fs::write(
            env.install_root.join("launcher_settings.toml"),
            "distribution = \"app\"\n",
        )
        .unwrap();
        fs::write(env.install_root.join("install-state").join("handoff.toml"), "stale\n").unwrap();
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(2));

        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        prepare_phoenix_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));
        assert!(lines.iter().any(|l| l.starts_with("[+] patched startup check")));
        assert!(!env.install_root.join("install-state").join("handoff.toml").exists());
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("phoenix"));
        assert!(events.windows(2).all(|w| w[1].0 >= w[0].0), "events: {events:?}");
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Phoenix files",
                "Applying patch",
                "Patch applied",
                "Updating launcher",
                "Finalizing patch",
            ]
        );
        assert_eq!(
            events
                .iter()
                .find(|(_, t)| t.starts_with("Applying patch"))
                .unwrap()
                .0,
            0.55
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn launch_prep_uses_existing_backup() {
        let (root, env, exe) = setup();
        let first = switch_to_phoenix(&env);
        assert!(first.ok, "lines: {:?}", first.lines);
        // Restore the original client bytes at the patch site, keep the backup.
        {
            let mut f = OpenOptions::new().write(true).open(&exe).unwrap();
            f.seek(SeekFrom::Start(0x66c)).unwrap();
            f.write_all(&ORIGINAL_PREFIX).unwrap();
        }
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Original);

        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        prepare_phoenix_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Phoenix files",
                "Using existing backup",
                "Applying patch",
                "Patch applied",
                "Updating launcher",
                "Finalizing patch",
            ]
        );
        assert!(events.windows(2).all(|w| w[1].0 >= w[0].0), "events: {events:?}");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn launch_prep_unknown_gate_fails_before_launch() {
        let (root, env, exe) = setup();
        {
            let mut f = OpenOptions::new().write(true).open(&exe).unwrap();
            f.seek(SeekFrom::Start(0x66c)).unwrap();
            f.write_all(&[0xde, 0xad, 0xbe, 0xef]).unwrap();
        }
        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        let err = prepare_phoenix_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap_err();
        assert!(err.contains("unexpected bytes"), "{err}");
        assert_eq!(friendly_error(&err), "Unrecognized client version");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1, "Checking Phoenix files…");
        assert!(!env.base_dir.join("backup").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn find_legacy_picks_newest_app_build() {
        let (root, env, _exe) = setup();
        for (name, bytes) in [("app-1.0.9274", &b"old"[..]), ("app-1.0.9275", &b"new"[..]), ("app-2.0.0", &b"other"[..])] {
            let dir = env.install_root.join(name);
            #[cfg(target_os = "windows")]
            {
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("Discord.exe"), bytes).unwrap();
            }
            #[cfg(unix)]
            create_native_client(&dir, bytes);
        }
        let found = find_legacy_exe(&env.install_root).unwrap();
        assert_eq!(found, client_path(&env.install_root.join("app-1.0.9275")));
        let _ = fs::remove_dir_all(root);
    }

    // -----------------------------------------------------------------------
    // Phoenix auto-provisioning tests (local loopback HTTP server only)
    // -----------------------------------------------------------------------
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    const SAMPLE_SHA: &str =
        "4872f0c8317f39320c6374387dd04417b77ea5ba38b9755d575bc2268393d9cb";

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex(&hasher.finalize()[..])
    }

    fn manifest_json(version: &str, size: usize, sha: &str, url: &str) -> String {
        let parts: Vec<u64> = version
            .split('.')
            .map(|piece| piece.parse::<u64>().unwrap())
            .collect();
        format!(
            "{{\"full\":{{\"host_version\":{:?},\"package_size\":{},\"package_sha256\":\"{}\",\"url\":\"{}\"}},\"deltas\":[],\"required_update\":true}}",
            parts, size, sha, url
        )
    }

    fn compress_entries(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_entry_type(tar::EntryType::Regular);
                builder.append_data(&mut header, path, data.as_slice()).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 4, 22);
        encoder.write_all(&tar_bytes).unwrap();
        encoder.into_inner()
    }

    fn compressed_distro(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let owned: Vec<(String, Vec<u8>)> = entries
            .iter()
            .map(|(path, data)| ((*path).to_string(), data.to_vec()))
            .collect();
        compress_entries(&owned)
    }

    fn compressed_distro_owned(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        compress_entries(entries)
    }

    /// A valid staging payload for this platform, expressed as archive entries
    /// under `files/` the way Discord's `full.distro` lays them out.
    fn distro_entries() -> Vec<(String, Vec<u8>)> {
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        #[cfg(target_os = "windows")]
        {
            entries.push(("files/Discord.exe".to_string(), synthetic_pe()));
        }
        #[cfg(target_os = "macos")]
        {
            let mut macho = vec![0xCF, 0xFA, 0xED, 0xFE];
            macho.extend_from_slice(&[0u8; 60]);
            entries.push((
                format!("files/{}", platform::CLIENT_REL_PATH),
                macho,
            ));
            entries.push((
                "files/Discord.app/Contents/Info.plist".to_string(),
                b"<plist/>".to_vec(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            entries.push((
                "files/Discord".to_string(),
                b"#!/bin/sh\nexec \"$(dirname \"$0\")/bin/discord-phoenix\" \"$@\"\n".to_vec(),
            ));
            let mut elf = b"\x7fELF".to_vec();
            elf.extend_from_slice(&[0u8; 60]);
            entries.push(("files/bin/discord-phoenix".to_string(), elf));
        }
        entries.push((
            "files/resources/version.txt".to_string(),
            b"resource-ok".to_vec(),
        ));
        entries.push(("files/locales/en-US.pak".to_string(), b"locale".to_vec()));
        entries.push((
            "delta_manifest.json".to_string(),
            b"{\"skip\":true}".to_vec(),
        ));
        entries
    }

    fn brotli_wrap(tar_bytes: &[u8]) -> Vec<u8> {
        let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 4, 22);
        encoder.write_all(tar_bytes).unwrap();
        encoder.into_inner()
    }

    /// Hand-built tar entry; `tar::Builder` refuses to emit traversal paths, but
    /// the extractor must reject hostile archives that arrive over the wire.
    fn raw_tar_entry(name: &str, typeflag: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 512];
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() < 100);
        out[..name_bytes.len()].copy_from_slice(name_bytes);
        out[100..108].copy_from_slice(b"0000644\0");
        out[108..116].copy_from_slice(b"0000000\0");
        out[116..124].copy_from_slice(b"0000000\0");
        let size_field = format!("{:011o}\0", data.len());
        out[124..136].copy_from_slice(size_field.as_bytes());
        out[136..148].copy_from_slice(b"00000000000\0");
        out[148..156].copy_from_slice(b"        ");
        out[156] = typeflag;
        let link_bytes = linkname.as_bytes();
        assert!(link_bytes.len() < 100);
        out[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
        out[257..263].copy_from_slice(b"ustar\0");
        out[263..265].copy_from_slice(b"00");
        let sum: u32 = out.iter().map(|&b| b as u32).sum();
        let checksum = format!("{sum:06o}\0 ");
        out[148..156].copy_from_slice(checksum.as_bytes());
        let mut result = out;
        result.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        result.extend(std::iter::repeat_n(0u8, pad));
        result
    }

    fn raw_tar(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            out.extend_from_slice(entry);
        }
        out.extend(std::iter::repeat_n(0u8, 1024));
        out
    }

    fn fresh_env() -> (PathBuf, Env) {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "phoenix_control_prov_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let env = Env {
            base_dir: root.join("app"),
            install_root: root.join("Discord"),
        };
        (root, env)
    }

    struct LocalHttp {
        base: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl LocalHttp {
        fn start(build_manifest: impl FnOnce(&str) -> String, archive: Vec<u8>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let port = listener.local_addr().unwrap().port();
            let base = format!("http://127.0.0.1:{port}");
            let manifest = build_manifest(&base);
            listener.set_nonblocking(true).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let loop_requests = requests.clone();
            let loop_stop = stop.clone();
            let handle = std::thread::spawn(move || {
                while !loop_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            // Windows accepted sockets inherit the listener's
                            // non-blocking flag; force blocking I/O per connection.
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buffer = [0u8; 4096];
                            let read = stream.read(&mut buffer).unwrap_or(0);
                            let head = String::from_utf8_lossy(&buffer[..read]);
                            let path = head
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("/")
                                .to_string();
                            loop_requests.lock().unwrap().push(path.clone());
                            let (status, body): (&str, &[u8]) = if path == "/manifest.json" {
                                ("200 OK", manifest.as_bytes())
                            } else if path == "/full.distro" {
                                ("200 OK", archive.as_slice())
                            } else {
                                ("404 Not Found", b"not found".as_slice())
                            };
                            let header = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(body);
                            let _ = stream.flush();
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                base,
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn manifest_url(&self) -> String {
            format!("{}/manifest.json", self.base)
        }

        fn requested(&self, path: &str) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| entry.as_str() == path)
                .count()
        }
    }

    impl Drop for LocalHttp {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn assert_monotonic_progress(events: &[(f32, String)]) {
        assert!(
            events.windows(2).all(|w| w[1].0 >= w[0].0),
            "events: {events:?}"
        );
        assert!(
            events.iter().all(|(f, _)| (0.0..=1.0).contains(f)),
            "events: {events:?}"
        );
    }

    #[test]
    fn manifest_parsing_and_url_validation() {
        let body = format!(
            "{{\"full\":{{\"host_version\":[2,0,101989],\"package_size\":231400509,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"https://stable.dl2.discordapp.net/distro/phoenix/stable/win/x64/2.0.101989/full.distro\"}}}}"
        );
        let manifest = parse_manifest(&body).unwrap();
        assert_eq!(manifest.version, vec![2, 0, 101989]);
        assert_eq!(manifest.version_text, "2.0.101989");
        assert_eq!(manifest.size, 231400509);
        assert_eq!(manifest.sha256, SAMPLE_SHA);
        assert!(manifest.url.ends_with("/2.0.101989/full.distro"));

        for bad in [
            "not json".to_string(),
            "{}".to_string(),
            "{\"full\":{\"host_version\":[],\"package_size\":1,\"package_sha256\":\"".to_string()
                + SAMPLE_SHA
                + "\",\"url\":\"https://discord.com/x\"}}",
            format!(
                "{{\"full\":{{\"host_version\":[2,0,1],\"package_size\":0,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"https://discord.com/x\"}}}}"
            ),
            "{\"full\":{\"host_version\":[2,0,1],\"package_size\":5,\"package_sha256\":\"abc\",\"url\":\"https://discord.com/x\"}}".to_string(),
            format!(
                "{{\"full\":{{\"host_version\":[2,0,1],\"package_size\":5,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"https://evil.example/full.distro\"}}}}"
            ),
            format!(
                "{{\"full\":{{\"host_version\":[2,0,1],\"package_size\":5,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"http://discord.com/full.distro\"}}}}"
            ),
            format!(
                "{{\"full\":{{\"host_version\":[2,0,1],\"package_size\":5,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"https://discord.com.evil.example/full.distro\"}}}}"
            ),
        ] {
            assert!(parse_manifest(&bad).is_err(), "accepted: {bad}");
        }
        assert!(parse_manifest(&format!(
            "{{\"full\":{{\"host_version\":[2,0,1],\"package_size\":5,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"http://127.0.0.1:8080/full.distro\"}}}}"
        ))
        .is_ok());
    }

    #[test]
    fn http_agent_selects_native_tls_provider() {
        let agent = http_agent(Some(Duration::from_secs(5)), 2, 2, Some(2));
        let tls = agent.config().tls_config();
        assert_eq!(tls.provider(), ureq::tls::TlsProvider::NativeTls);
        assert!(matches!(
            tls.root_certs(),
            ureq::tls::RootCerts::PlatformVerifier
        ));
    }

    #[test]
    fn version_comparison_is_numeric() {
        assert_eq!(std::cmp::Ordering::Greater, compare_versions(&[2, 0, 101989], &[2, 0, 101988]));
        assert_eq!(std::cmp::Ordering::Less, compare_versions(&[2, 0, 999], &[2, 0, 1000]));
        assert_eq!(std::cmp::Ordering::Equal, compare_versions(&[2, 0, 1], &[2, 0, 1, 0]));
        assert_eq!(std::cmp::Ordering::Greater, compare_versions(&[2, 1], &[2, 0, 99999]));
    }

    #[test]
    fn provision_decision_handles_missing_outdated_current() {
        let (root, env) = fresh_env();
        let manifest = parse_manifest(&format!(
            "{{\"full\":{{\"host_version\":[2,0,101989],\"package_size\":10,\"package_sha256\":\"{SAMPLE_SHA}\",\"url\":\"https://discord.com/full.distro\"}}}}"
        ))
        .unwrap();
        assert_eq!(
            provisioning_decision(&env.install_root, &manifest),
            ProvisionDecision::Install { installed: None }
        );

        let old_dir = env.install_root.join("phoenix-2.0.101321");
        write_client_file(&old_dir, b"MZold");
        assert_eq!(
            provisioning_decision(&env.install_root, &manifest),
            ProvisionDecision::Install {
                installed: Some(vec![2, 0, 101321])
            }
        );

        let current_dir = env.install_root.join("phoenix-2.0.101989");
        write_client_file(&current_dir, b"MZcurrent");
        match provisioning_decision(&env.install_root, &manifest) {
            ProvisionDecision::UpToDate { version, exe } => {
                assert_eq!(version, vec![2, 0, 101989]);
                assert_eq!(exe, client_path(&current_dir));
            }
            other => panic!("unexpected decision: {other:?}"),
        }

        let newer_dir = env.install_root.join("phoenix-2.0.102000");
        write_client_file(&newer_dir, b"MZnew");
        match provisioning_decision(&env.install_root, &manifest) {
            ProvisionDecision::UpToDate { version, .. } => assert_eq!(version, vec![2, 0, 102000]),
            other => panic!("unexpected decision: {other:?}"),
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn install_state_pointer_upsert_preserves_other_keys() {
        assert_eq!(
            upsert_toml_next("", "2.0.101989"),
            "next = \"2.0.101989\"\n"
        );
        assert_eq!(
            upsert_toml_next("next = \"2.0.101321\"\n", "2.0.101989"),
            "next = \"2.0.101989\"\n"
        );
        assert_eq!(
            upsert_toml_next("channel = \"stable\"\nnext = \"1.0.0\"\n", "2.0.101989"),
            "channel = \"stable\"\nnext = \"2.0.101989\"\n"
        );
        assert_eq!(
            upsert_toml_next("channel = \"stable\"\n", "2.0.101989"),
            "next = \"2.0.101989\"\nchannel = \"stable\"\n"
        );
    }

    #[test]
    fn switch_downloads_verifies_extracts_and_patches_missing_phoenix() {
        let (root, env) = fresh_env();
        let archive = compressed_distro_owned(&distro_entries());
        let archive_sha = sha256_hex(&archive);
        let size = archive.len();
        let server = LocalHttp::start(
            |base| {
                manifest_json(
                    "2.0.101989",
                    size,
                    &archive_sha,
                    &format!("{base}/full.distro"),
                )
            },
            archive,
        );
        let mut events: Vec<(f32, String)> = Vec::new();
        let outcome = switch_to_phoenix_with(&env, &server.manifest_url(), &mut |fraction, text| {
            events.push((fraction, text));
        });
        assert!(outcome.ok, "lines: {:?}", outcome.lines);
        assert!(outcome
            .lines
            .iter()
            .any(|line| line == "[+] installed phoenix-2.0.101989"));

        let installed_dir = env.install_root.join("phoenix-2.0.101989");
        let exe = client_path(&installed_dir);
        let state = read_patch_state(&exe).unwrap();
        if platform::GATE_PATCH_SUPPORTED {
            assert_eq!(state.gate, Gate::Patched(1));
            let (orig, _) = backup_paths(&env, &exe);
            assert!(orig.is_file());
        } else {
            assert_eq!(state.gate, Gate::Native);
            assert!(outcome
                .lines
                .iter()
                .any(|line| line.starts_with("[+] native client verified on ")));
        }
        assert_eq!(
            fs::read(installed_dir.join("resources").join("version.txt")).unwrap(),
            b"resource-ok"
        );
        assert!(installed_dir.join("locales").join("en-US.pak").is_file());
        assert!(!installed_dir.join("delta_manifest.json").exists());
        assert_eq!(
            fs::read_to_string(env.install_root.join("launcher_settings.toml")).unwrap(),
            "distribution = \"phoenix\"\n"
        );
        assert_eq!(
            fs::read_to_string(env.install_root.join("install-state").join("phoenix.toml")).unwrap(),
            "next = \"2.0.101989\"\n"
        );
        let leftovers: Vec<String> = fs::read_dir(&env.install_root)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".phoenix-patcher-"))
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        assert_eq!(server.requested("/manifest.json"), 1);
        assert_eq!(server.requested("/full.distro"), 1);

        assert_monotonic_progress(&events);
        let stages = progress_stages(&events);
        let expected: Vec<&str> = if platform::GATE_PATCH_SUPPORTED {
            vec![
                "Checking for Phoenix updates",
                "Downloading Phoenix 2.0.101989",
                "Verifying Phoenix download",
                "Extracting Phoenix",
                "Installing Phoenix",
                "Phoenix 2.0.101989 installed",
                "Checking Phoenix files",
                "Backing up original client",
                "Applying patch",
                "Patch applied",
                "Phoenix ready",
            ]
        } else {
            vec![
                "Checking for Phoenix updates",
                "Downloading Phoenix 2.0.101989",
                "Verifying Phoenix download",
                "Extracting Phoenix",
                "Installing Phoenix",
                "Phoenix 2.0.101989 installed",
                "Checking Phoenix files",
                "Verifying client",
                "Client verified",
                "Phoenix ready",
            ]
        };
        assert_eq!(stages, expected);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn ensure_skips_download_when_install_is_current() {
        let (root, env) = fresh_env();
        let current_dir = env.install_root.join("phoenix-2.0.101989");
        write_client_file(&current_dir, b"MZcurrent");
        let archive = compressed_distro(&[("files/Discord.exe", &b"MZother"[..])]);
        let archive_sha = sha256_hex(&archive);
        let size = archive.len();
        let server = LocalHttp::start(
            |base| {
                manifest_json(
                    "2.0.101989",
                    size,
                    &archive_sha,
                    &format!("{base}/full.distro"),
                )
            },
            archive,
        );
        let mut lines = Vec::new();
        let mut events: Vec<(f32, String)> = Vec::new();
        let updated = ensure_latest_phoenix(
            &env,
            &server.manifest_url(),
            &mut lines,
            &mut |fraction, text| events.push((fraction, text)),
        )
        .unwrap();
        assert!(!updated);
        assert!(lines.iter().any(|line| line == "[=] Phoenix up to date (phoenix-2.0.101989)"));
        assert!(fs::read(client_path(&current_dir)).unwrap().ends_with(b"MZcurrent"));
        assert_eq!(server.requested("/manifest.json"), 1);
        assert_eq!(server.requested("/full.distro"), 0);
        assert_monotonic_progress(&events);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn outdated_install_is_updated_without_touching_existing_version() {
        let (root, env) = fresh_env();
        let old_dir = env.install_root.join("phoenix-2.0.101321");
        write_client_file(&old_dir, b"MZold");
        let archive = compressed_distro_owned(&distro_entries());
        let archive_sha = sha256_hex(&archive);
        let size = archive.len();
        let server = LocalHttp::start(
            |base| {
                manifest_json(
                    "2.0.101989",
                    size,
                    &archive_sha,
                    &format!("{base}/full.distro"),
                )
            },
            archive,
        );
        let mut lines = Vec::new();
        let updated = ensure_latest_phoenix(
            &env,
            &server.manifest_url(),
            &mut lines,
            &mut |_, _| {},
        )
        .unwrap();
        assert!(updated);
        assert!(lines.iter().any(|line| line == "[+] updated phoenix-2.0.101989"));
        assert_eq!(fs::read(client_path(&old_dir)).unwrap(), b"MZold");
        assert!(client_path(&env.install_root.join("phoenix-2.0.101989")).is_file());
        assert_eq!(
            fs::read_to_string(env.install_root.join("install-state").join("phoenix.toml")).unwrap(),
            "next = \"2.0.101989\"\n"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn checksum_mismatch_fails_cleanly_and_removes_staging_files() {
        let (root, env) = fresh_env();
        let archive = compressed_distro_owned(&distro_entries());
        let good_sha = sha256_hex(&archive);
        let bad_sha = "0".repeat(64);
        assert_ne!(good_sha, bad_sha);
        let size = archive.len();
        let server = LocalHttp::start(
            |base| {
                manifest_json(
                    "2.0.101989",
                    size,
                    &bad_sha,
                    &format!("{base}/full.distro"),
                )
            },
            archive,
        );
        let mut lines = Vec::new();
        let err = ensure_latest_phoenix(
            &env,
            &server.manifest_url(),
            &mut lines,
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(err.starts_with("download verification failed"), "{err}");
        assert_eq!(friendly_error(&err), "Phoenix download failed verification");
        assert!(!env.install_root.join("phoenix-2.0.101989").exists());
        if env.install_root.is_dir() {
            let leftovers: Vec<String> = fs::read_dir(&env.install_root)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(".phoenix-patcher-"))
                .collect();
            assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn running_phoenix_blocks_update_before_download() {
        let (root, env) = fresh_env();
        let old_dir = env.install_root.join("phoenix-2.0.101321");
        write_client_file(&old_dir, b"MZold");
        let archive = compressed_distro_owned(&distro_entries());
        let archive_sha = sha256_hex(&archive);
        let size = archive.len();
        let server = LocalHttp::start(
            |base| {
                manifest_json(
                    "2.0.101989",
                    size,
                    &archive_sha,
                    &format!("{base}/full.distro"),
                )
            },
            archive,
        );
        let mut lines = Vec::new();
        let err = ensure_latest_phoenix_with(
            &env,
            &server.manifest_url(),
            &|_| true,
            &mut lines,
            &mut |_, _| {},
        )
        .unwrap_err();
        assert!(err.contains("close Phoenix first"), "{err}");
        assert_eq!(friendly_error(&err), "Close Phoenix, then try again");
        assert_eq!(server.requested("/manifest.json"), 1);
        assert_eq!(server.requested("/full.distro"), 0);
        assert!(!env.install_root.join("phoenix-2.0.101989").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn extract_rejects_traversal_paths_and_links() {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "phoenix_control_extract_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // Traversal entry must be rejected and nothing may escape the stage.
        let archive_bytes = brotli_wrap(&raw_tar(&[
            raw_tar_entry("files/Discord.exe", b'0', "", b"MZfake"),
            raw_tar_entry("files/../escape.txt", b'0', "", b"nope"),
        ]));
        let archive = root.join("evil.distro");
        fs::write(&archive, &archive_bytes).unwrap();
        let stage = root.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let err = extract_distro(&archive, &stage, &mut |_| {}).unwrap_err();
        assert!(err.contains("unsafe path"), "{err}");
        assert!(!root.join("escape.txt").exists());
        assert!(!stage.parent().unwrap().join("escape.txt").exists());

        // Symlink entries are unsupported even when the path stays under files/.
        let symlink_bytes = brotli_wrap(&raw_tar(&[raw_tar_entry(
            "files/Discord.exe",
            b'2',
            "/etc/passwd",
            b"",
        )]));
        let symlink_archive = root.join("symlink.distro");
        fs::write(&symlink_archive, &symlink_bytes).unwrap();
        let stage2 = root.join("stage2");
        fs::create_dir_all(&stage2).unwrap();
        let err = extract_distro(&symlink_archive, &stage2, &mut |_| {}).unwrap_err();
        assert!(err.contains("unsupported entry type"), "{err}");
        assert!(!stage2.join("Discord.exe").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn launch_provisions_missing_phoenix_then_reports_spawn_failure() {
        let (root, env) = fresh_env();
        let archive = compressed_distro_owned(&distro_entries());
        let archive_sha = sha256_hex(&archive);
        let size = archive.len();
        let server = LocalHttp::start(
            |base| {
                manifest_json(
                    "2.0.101989",
                    size,
                    &archive_sha,
                    &format!("{base}/full.distro"),
                )
            },
            archive,
        );
        let mut events: Vec<(f32, String)> = Vec::new();
        let outcome = launch_phoenix_with(&env, &server.manifest_url(), &mut |fraction, text| {
            events.push((fraction, text));
        });
        // The test archive's client is not runnable (synthetic PE on Windows,
        // non-executable regular files on Unix), so spawn fails after the
        // install and verify phases; everything before that must have succeeded.
        assert!(!outcome.ok);
        assert!(
            outcome
                .lines
                .iter()
                .any(|line| line == "[+] installed phoenix-2.0.101989"),
            "lines: {:?}",
            outcome.lines
        );
        assert!(outcome
            .lines
            .iter()
            .any(|line| line.starts_with("[!] launch failed")));
        let exe = client_path(&env.install_root.join("phoenix-2.0.101989"));
        if platform::GATE_PATCH_SUPPORTED {
            assert!(outcome.lines.iter().any(|line| line.contains("startup check verified")));
            assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Patched(1));
        } else {
            assert!(
                outcome
                    .lines
                    .iter()
                    .any(|line| line.starts_with("[+] native client verified on ")),
                "lines: {:?}",
                outcome.lines
            );
            assert_eq!(read_patch_state(&exe).unwrap().gate, Gate::Native);
        }
        assert_monotonic_progress(&events);
        let stages = progress_stages(&events);
        assert!(stages.contains(&"Downloading Phoenix 2.0.101989".to_string()), "{stages:?}");
        assert!(stages.contains(&"Extracting Phoenix".to_string()), "{stages:?}");
        assert!(stages.contains(&"Checking Phoenix files".to_string()), "{stages:?}");
        assert_eq!(stages.last().map(String::as_str), Some("Starting Phoenix"));
        let _ = fs::remove_dir_all(root);
    }

    // -----------------------------------------------------------------------
    // Non-Windows native client paths
    // -----------------------------------------------------------------------
    #[cfg(unix)]
    #[test]
    fn switch_phoenix_native_roundtrip() {
        let (root, env, exe) = setup();
        let before = fs::read(&exe).unwrap();
        let status = load_status(&env);
        assert!(status.ok, "{:?}", status.error);
        assert_eq!(status.gate, Gate::Native);
        assert_eq!(status.build_name, "phoenix-9.9.9");
        assert!(!status.backup_present);
        assert!(!status.distribution_phoenix);
        assert!(status.handoff_present);

        let out = switch_to_phoenix(&env);
        assert!(out.ok, "lines: {:?}", out.lines);
        assert!(out
            .lines
            .iter()
            .any(|l| l.starts_with("[+] native client verified on ")));
        assert_eq!(fs::read(&exe).unwrap(), before);
        // No client binary backup: only launcher config is snapshotted.
        assert!(!env.base_dir.join("backup").join("phoenix-9.9.9").exists());
        assert!(env.base_dir.join("backup").join("config").join("launcher_settings.toml").is_file());
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("\"phoenix\""));
        assert!(!env.install_root.join("install-state").join("handoff.toml").exists());
        let status = load_status(&env);
        assert!(status.ok, "{:?}", status.error);
        assert_eq!(status.gate, Gate::Native);
        assert!(status.distribution_phoenix);
        assert!(!status.handoff_present);
        assert!(!status.backup_present);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn launch_prep_native_verifies_without_backup() {
        let (root, env, exe) = setup();
        let before = fs::read(&exe).unwrap();
        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        let prepared = prepare_phoenix_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(prepared, exe);
        assert_eq!(fs::read(&exe).unwrap(), before);
        assert!(!env.base_dir.join("backup").join("phoenix-9.9.9").exists());
        assert!(lines
            .iter()
            .any(|l| l.starts_with("[+] native client verified on ")));
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("\"phoenix\""));
        assert!(!env.install_root.join("install-state").join("handoff.toml").exists());
        assert_monotonic_progress(&events);
        assert_eq!(events.first().unwrap().0, 0.02);
        assert_eq!(events.last().unwrap().0, 0.86);
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Phoenix files",
                "Verifying client",
                "Client verified",
                "Updating launcher",
                "Finalizing patch",
            ]
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn launch_prep_legacy_native_skips_restore() {
        let (root, env, exe) = setup();
        let before = fs::read(&exe).unwrap();
        let legacy_dir = env.install_root.join("app-1.0.9275");
        create_native_client(&legacy_dir, b"legacy");
        let legacy_exe = client_path(&legacy_dir);
        let switched = switch_to_phoenix(&env);
        assert!(switched.ok, "lines: {:?}", switched.lines);

        let mut events: Vec<(f32, String)> = Vec::new();
        let mut lines = Vec::new();
        let prepared = prepare_legacy_for_launch(&env, &mut lines, &mut |fraction, text| {
            events.push((fraction, text));
        })
        .unwrap();
        assert_eq!(prepared, legacy_exe);
        assert_eq!(fs::read(&exe).unwrap(), before);
        assert!(!lines.iter().any(|l| l.contains("restoring original")));
        assert!(!lines.iter().any(|l| l.contains("original Discord.exe restored")));
        // Native gates skip restore and only roll the launcher back via backup.
        assert!(lines
            .iter()
            .any(|l| l.starts_with("[+] restored ") && l.ends_with("from backup")));
        assert!(fs::read_to_string(env.install_root.join("launcher_settings.toml"))
            .unwrap()
            .contains("\"app\""));
        assert_monotonic_progress(&events);
        assert_eq!(
            progress_stages(&events),
            vec![
                "Checking Legacy files",
                "Legacy client already original",
                "Updating launcher",
                "Finalizing launcher",
            ]
        );
        assert_eq!(events.first().unwrap().0, 0.05);
        assert_eq!(events.last().unwrap().0, 0.86);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn native_payload_validation_rejects_missing_and_truncated_client() {
        let (root, env) = fresh_env();
        let stage = root.join("stage");
        fs::create_dir_all(&stage).unwrap();

        let err = platform::validate_client_payload(&stage).unwrap_err();
        assert!(err.starts_with("extract failed:"), "{err}");

        // A valid client tree passes; a corrupt magic is refused.
        let good_dir = stage.join("good");
        create_native_client(&good_dir, b"ok");
        platform::validate_client_payload(&good_dir).unwrap();
        let good_exe = client_path(&good_dir);
        platform::validate_client_file(&good_exe).unwrap();

        let bad_dir = stage.join("bad");
        let bad_exe = client_path(&bad_dir);
        fs::create_dir_all(bad_exe.parent().unwrap()).unwrap();
        fs::write(&bad_exe, b"not a client").unwrap();
        let err = platform::validate_client_payload(&bad_dir).unwrap_err();
        assert!(err.starts_with("extract failed:"), "{err}");
        assert!(platform::validate_client_file(&bad_exe).is_err());

        // Linux also checks the sibling ELF; macOS only the Mach-O binary.
        #[cfg(target_os = "linux")]
        {
            let partial = stage.join("partial");
            let launcher = client_path(&partial);
            fs::create_dir_all(launcher.parent().unwrap()).unwrap();
            fs::write(&launcher, b"#!/bin/sh\n").unwrap();
            let err = platform::validate_client_payload(&partial).unwrap_err();
            assert!(err.contains("bin/discord-phoenix"), "{err}");
        }
        let _ = env;
        let _ = fs::remove_dir_all(root);
    }
}
