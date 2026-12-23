//! Pure-Rust FIPS 180-4 SHA-256 source-file provenance hashing and manifest verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::schema::{ActionTransition, NotMappedSurface, TransitionLibrary};

const H_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: H_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];

            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice length is 64");
            self.compress(block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len: u64 = self.total_len.wrapping_mul(8);

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for i in 0..64 {
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

fn to_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Exact FIPS 180-4 SHA-256 digest of `data`, formatted as a 64-character lowercase hex string.
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    to_hex_lower(&hasher.finalize())
}

/// Computes the FIPS 180-4 SHA-256 digest of the file at `path` via streaming reads.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
        }
    }
    Ok(to_hex_lower(&hasher.finalize()))
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}

fn normalize_evidence_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = match trimmed.rsplit_once(':') {
        Some((lhs, rhs)) if !rhs.is_empty() && rhs.parse::<usize>().is_ok() => lhs,
        _ => trimmed,
    };
    let mut rel = stripped.trim();
    while let Some(rest) = rel.strip_prefix("./") {
        rel = rest;
    }
    if rel.is_empty()
        || rel.starts_with('<')
        || rel.contains("://")
        || rel.contains('\0')
        || !is_safe_rel_path(rel)
    {
        return None;
    }
    Some(rel.to_string())
}

fn resolve_contained_file(repo_root: &Path, rel: &str) -> Option<std::path::PathBuf> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let candidate = repo_root.join(rel);
    if !candidate.is_file() {
        return None;
    }
    let root_canon = fs::canonicalize(repo_root).ok()?;
    let file_canon = fs::canonicalize(&candidate).ok()?;
    if !file_canon.starts_with(&root_canon) {
        return None;
    }
    Some(file_canon)
}

/// Scans all `evidence` strings across triggers, branches, guards, effects, and `not_mapped`,
/// stripping trailing `:line` suffixes and returning sorted unique safe relative file paths.
pub fn collect_evidence_paths(
    actions: &[ActionTransition],
    not_mapped: &[NotMappedSurface],
) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();

    for action in actions {
        for trigger in &action.triggers {
            for ev in &trigger.evidence {
                if let Some(p) = normalize_evidence_path(ev) {
                    paths.insert(p);
                }
            }
        }
        for branch in &action.branches {
            for ev in &branch.evidence {
                if let Some(p) = normalize_evidence_path(ev) {
                    paths.insert(p);
                }
            }
            for guard in &branch.guards {
                if let Some(p) = normalize_evidence_path(&guard.evidence) {
                    paths.insert(p);
                }
            }
            for effect in &branch.effects {
                for ev in &effect.evidence {
                    if let Some(p) = normalize_evidence_path(ev) {
                        paths.insert(p);
                    }
                }
            }
        }
    }

    for nm in not_mapped {
        if let Some(p) = normalize_evidence_path(&nm.evidence) {
            paths.insert(p);
        }
    }

    paths
}

/// Hashes every existing safe relative evidence file under `repo_root`.
pub fn hash_evidence_files(
    repo_root: &Path,
    actions: &[ActionTransition],
    not_mapped: &[NotMappedSurface],
) -> BTreeMap<String, String> {
    let mut hashes = BTreeMap::new();
    for rel in collect_evidence_paths(actions, not_mapped) {
        if let Some(full) = resolve_contained_file(repo_root, &rel)
            && let Ok(digest) = sha256_file(&full)
        {
            hashes.insert(rel, digest);
        }
    }
    hashes
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashMismatch {
    pub path: String,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashVerifyReport {
    pub ok: bool,
    pub checked: usize,
    pub mismatched: Vec<HashMismatch>,
    pub missing_files: Vec<String>,
}

/// Re-hashes every entry in `lib.source_hashes` against `repo_root` and reports mismatches or missing files.
pub fn verify_manifest_hashes(repo_root: &Path, lib: &TransitionLibrary) -> HashVerifyReport {
    let mut checked = 0usize;
    let mut mismatched = Vec::new();
    let mut missing_files = Vec::new();

    for (rel, expected) in &lib.source_hashes {
        checked += 1;
        let Some(full) = resolve_contained_file(repo_root, rel) else {
            missing_files.push(rel.clone());
            continue;
        };
        match sha256_file(&full) {
            Ok(actual) if actual == *expected => {}
            Ok(actual) => mismatched.push(HashMismatch {
                path: rel.clone(),
                expected: expected.clone(),
                actual,
            }),
            Err(_) => missing_files.push(rel.clone()),
        }
    }

    let ok = mismatched.is_empty() && missing_files.is_empty();
    HashVerifyReport {
        ok,
        checked,
        mismatched,
        missing_files,
    }
}
