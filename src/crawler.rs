//! Parallel zero-fd stat crawler and Watchman-compatible clock/delta tracker.

use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Root markers searched in priority order by `watch-project`, matching Watchman.
const PRIMARY_ROOT_MARKER: &str = ".watchmanconfig";
const VCS_ROOT_MARKERS: &[&str] = &[".buckroot", ".git", ".hg", ".svn"];
const DEFAULT_IGNORE_VCS: &[&str] = &[".git", ".hg", ".svn"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    BlockDev,
    CharDev,
    Unknown,
}

impl FileType {
    pub fn as_watchman_str(self) -> &'static str {
        match self {
            FileType::File => "f",
            FileType::Dir => "d",
            FileType::Symlink => "l",
            FileType::Fifo => "p",
            FileType::Socket => "s",
            FileType::BlockDev => "b",
            FileType::CharDev => "c",
            FileType::Unknown => "?",
        }
    }

    pub fn from_watchman_str(s: &str) -> Option<Self> {
        match s {
            "f" => Some(FileType::File),
            "d" => Some(FileType::Dir),
            "l" => Some(FileType::Symlink),
            "p" => Some(FileType::Fifo),
            "s" => Some(FileType::Socket),
            "b" => Some(FileType::BlockDev),
            "c" => Some(FileType::CharDev),
            "?" => Some(FileType::Unknown),
            _ => None,
        }
    }

    fn from_fs(ft: fs::FileType) -> Self {
        if ft.is_file() {
            FileType::File
        } else if ft.is_dir() {
            FileType::Dir
        } else if ft.is_symlink() {
            FileType::Symlink
        } else if ft.is_fifo() {
            FileType::Fifo
        } else if ft.is_socket() {
            FileType::Socket
        } else if ft.is_block_device() {
            FileType::BlockDev
        } else if ft.is_char_device() {
            FileType::CharDev
        } else {
            FileType::Unknown
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileMeta {
    pub file_type: FileType,
    pub size: u64,
    pub mode: u32,
    pub ino: u64,
    pub dev: u64,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl FileMeta {
    fn from_metadata(m: &fs::Metadata) -> Self {
        Self {
            file_type: FileType::from_fs(m.file_type()),
            size: m.size(),
            mode: m.mode(),
            ino: m.ino(),
            dev: m.dev(),
            uid: m.uid(),
            gid: m.gid(),
            nlink: m.nlink(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TrackedEntry {
    pub meta: FileMeta,
    pub exists: bool,
    pub created_tick: u64,
    pub observed_tick: u64,
}

#[derive(Clone, Debug)]
pub struct WatchConfig {
    pub raw_json: serde_json::Value,
    pub ignore_dirs: HashSet<String>,
    pub ignore_vcs: HashSet<String>,
    pub idle_reap_age_seconds: Option<u64>,
    config_sig: Option<(i64, i64, u64, u64)>,
}

impl WatchConfig {
    pub fn load(root: &Path) -> Self {
        let path = root.join(PRIMARY_ROOT_MARKER);
        let sig = fs::symlink_metadata(&path)
            .ok()
            .map(|m| (m.mtime(), m.mtime_nsec(), m.size(), m.ino()));
        let raw_json = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));

        let mut ignore_dirs = HashSet::new();
        if let Some(arr) = raw_json.get("ignore_dirs").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let norm = normalize_rel(s);
                    if !norm.is_empty() {
                        ignore_dirs.insert(norm);
                    }
                }
            }
        }

        let ignore_vcs: HashSet<String> = match raw_json.get("ignore_vcs").and_then(|v| v.as_array()) {
            Some(arr) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(normalize_rel)
                .filter(|s| !s.is_empty())
                .collect(),
            None => DEFAULT_IGNORE_VCS.iter().map(|s| (*s).to_string()).collect(),
        };

        let idle_reap_age_seconds = raw_json
            .get("idle_reap_age_seconds")
            .and_then(|v| v.as_u64());

        Self {
            raw_json,
            ignore_dirs,
            ignore_vcs,
            idle_reap_age_seconds,
            config_sig: sig,
        }
    }

    pub fn is_stale(&self, root: &Path) -> bool {
        let path = root.join(PRIMARY_ROOT_MARKER);
        let sig = fs::symlink_metadata(&path)
            .ok()
            .map(|m| (m.mtime(), m.mtime_nsec(), m.size(), m.ino()));
        sig != self.config_sig
    }
}

fn normalize_rel(s: &str) -> String {
    s.trim().trim_start_matches("./").trim_matches('/').to_string()
}

/// Resolve the watch root and optional relative path for `watch-project`.
pub fn resolve_project_root(path: &Path) -> io::Result<(PathBuf, Option<String>)> {
    let canonical = fs::canonicalize(path)?;
    if !canonical.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is not a directory", canonical.display()),
        ));
    }

    // Priority 1: nearest ancestor with `.watchmanconfig`.
    let mut chosen: Option<PathBuf> = None;
    for anc in canonical.ancestors() {
        if anc.join(PRIMARY_ROOT_MARKER).exists() {
            chosen = Some(anc.to_path_buf());
            break;
        }
    }

    // Priority 2: nearest ancestor with `.buckroot` / `.git` / `.hg` / `.svn`.
    if chosen.is_none() {
        for anc in canonical.ancestors() {
            if VCS_ROOT_MARKERS.iter().any(|m| anc.join(m).exists()) {
                chosen = Some(anc.to_path_buf());
                break;
            }
        }
    }

    let root = chosen.unwrap_or_else(|| canonical.clone());
    let rel = canonical
        .strip_prefix(&root)
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().replace('\\', "/"));

    Ok((root, rel))
}

/// Crawl `root` in parallel using `lstat`, holding at most one open dir fd per worker thread
/// and zero fds after returning.
pub fn crawl_tree(root: &Path, config: &WatchConfig) -> Vec<(String, FileMeta)> {
    crawl_dir(root, "", config)
}

fn crawl_dir(abs_dir: &Path, rel_prefix: &str, config: &WatchConfig) -> Vec<(String, FileMeta)> {
    // Read all directory entries first, then drop ReadDir immediately so no dir fd stays open
    // while descending into subdirectories.
    let entries: Vec<(String, PathBuf)> = match fs::read_dir(abs_dir) {
        Ok(rd) => {
            let mut list = Vec::new();
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let rel = if rel_prefix.is_empty() {
                    name_str.into_owned()
                } else {
                    format!("{rel_prefix}/{name_str}")
                };
                if config.ignore_dirs.contains(&rel) {
                    continue;
                }
                list.push((rel, entry.path()));
            }
            list
        }
        Err(_) => return Vec::new(),
    };

    let mut results = Vec::with_capacity(entries.len());
    let mut subdirs = Vec::new();

    for (rel, abs_path) in entries {
        let meta = match fs::symlink_metadata(&abs_path) {
            Ok(m) => FileMeta::from_metadata(&m),
            Err(_) => continue, // transient disappearance during crawl
        };
        let is_dir = meta.file_type == FileType::Dir;
        let skip_descend = is_dir && config.ignore_vcs.contains(&rel);
        if is_dir && !skip_descend {
            subdirs.push((rel.clone(), abs_path));
        }
        results.push((rel, meta));
    }

    if subdirs.is_empty() {
        return results;
    }

    // Parallelize once there is meaningful branching; tiny dirs stay sequential to avoid overhead.
    if subdirs.len() >= 2 {
        let child_vecs: Vec<Vec<(String, FileMeta)>> = subdirs
            .into_par_iter()
            .map(|(rel, abs_path)| crawl_dir(&abs_path, &rel, config))
            .collect();
        for cv in child_vecs {
            results.extend(cv);
        }
    } else {
        for (rel, abs_path) in subdirs {
            results.extend(crawl_dir(&abs_path, &rel, config));
        }
    }

    results
}

/// Maintains the Watchman clock/entry table for a single watched root.
pub struct RootState {
    pub root: PathBuf,
    pub instance_id: u64,
    pub config: WatchConfig,
    pub tick: u64,
    pub min_valid_tick: u64,
    pub entries: HashMap<String, TrackedEntry>,
}

impl RootState {
    pub fn new(root: PathBuf, instance_id: u64) -> Self {
        let config = WatchConfig::load(&root);
        let initial = crawl_tree(&root, &config);
        let mut entries = HashMap::with_capacity(initial.len());
        for (rel, meta) in initial {
            entries.insert(
                rel,
                TrackedEntry {
                    meta,
                    exists: true,
                    created_tick: 1,
                    observed_tick: 1,
                },
            );
        }
        Self {
            root,
            instance_id,
            config,
            tick: 1,
            min_valid_tick: 1,
            entries,
        }
    }

    pub fn clock_string(&self) -> String {
        format!("c:{}:{}", self.instance_id, self.tick)
    }

    pub fn parse_clock(&self, clock: &str) -> Option<u64> {
        let rest = clock.strip_prefix("c:")?;
        let (inst, tick) = rest.split_once(':')?;
        let inst: u64 = inst.parse().ok()?;
        let tick: u64 = tick.parse().ok()?;
        if inst == self.instance_id && tick >= self.min_valid_tick && tick <= self.tick {
            Some(tick)
        } else {
            None
        }
    }

    /// Perform a fresh crawl and update the entry table.
    /// Returns true if any entry was added, modified, type-changed, or removed.
    pub fn refresh(&mut self) -> bool {
        if self.config.is_stale(&self.root) {
            self.config = WatchConfig::load(&self.root);
        }
        let scanned = crawl_tree(&self.root, &self.config);
        self.apply_scan(scanned)
    }

    /// Apply a completed filesystem scan to the entry table, advancing `tick` if anything changed.
    pub fn apply_scan(&mut self, scanned: Vec<(String, FileMeta)>) -> bool {
        let next_tick = self.tick + 1;
        let mut changed = false;

        let mut seen: HashSet<String> = HashSet::with_capacity(scanned.len());

        for (rel, meta) in scanned {
            seen.insert(rel.clone());
            match self.entries.get_mut(&rel) {
                None => {
                    self.entries.insert(
                        rel,
                        TrackedEntry {
                            meta,
                            exists: true,
                            created_tick: next_tick,
                            observed_tick: next_tick,
                        },
                    );
                    changed = true;
                }
                Some(existing) => {
                    if !existing.exists {
                        existing.meta = meta;
                        existing.exists = true;
                        existing.created_tick = next_tick;
                        existing.observed_tick = next_tick;
                        changed = true;
                    } else if existing.meta != meta {
                        // If a file was replaced by a dir/symlink (or vice versa), treat as newly created.
                        if existing.meta.file_type != meta.file_type {
                            existing.created_tick = next_tick;
                        }
                        existing.meta = meta;
                        existing.observed_tick = next_tick;
                        changed = true;
                    }
                }
            }
        }

        for (rel, entry) in self.entries.iter_mut() {
            if entry.exists && !seen.contains(rel) {
                entry.exists = false;
                entry.observed_tick = next_tick;
                changed = true;
            }
        }

        if changed {
            self.tick = next_tick;
            // Periodically prune ancient tombstones so deleted paths don't accumulate forever.
            const TOMBSTONE_WINDOW: u64 = 2000;
            if self.tick > self.min_valid_tick + TOMBSTONE_WINDOW {
                let cutoff = self.tick - TOMBSTONE_WINDOW / 2;
                self.entries.retain(|_, e| e.exists || e.observed_tick > cutoff);
                self.min_valid_tick = cutoff;
            }
        }

        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("statwatch-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_create_modify_delete_and_ignores() {
        let root = temp_dir("delta");
        fs::write(
            root.join(".watchmanconfig"),
            r#"{"ignore_dirs": ["ignored", "sub/skip"]}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("ignored")).unwrap();
        fs::write(root.join("ignored/secret.txt"), "x").unwrap();
        fs::create_dir_all(root.join("sub/skip")).unwrap();
        fs::write(root.join("sub/skip/nope.txt"), "x").unwrap();
        fs::write(root.join("a.txt"), "hello").unwrap();

        let mut state = RootState::new(fs::canonicalize(&root).unwrap(), 42);
        assert!(state.entries.contains_key("a.txt"));
        assert!(!state.entries.contains_key("ignored/secret.txt"));
        assert!(!state.entries.contains_key("sub/skip/nope.txt"));

        let t1 = state.tick;
        assert!(!state.refresh());
        assert_eq!(state.tick, t1);

        // Ignored file write should not trigger a change.
        fs::write(root.join("ignored/new.txt"), "y").unwrap();
        assert!(!state.refresh());

        // Create, modify, delete.
        fs::write(root.join("b.txt"), "new").unwrap();
        fs::write(root.join("a.txt"), "world!").unwrap();
        assert!(state.refresh());
        assert_eq!(state.tick, t1 + 1);
        assert!(state.entries["b.txt"].exists);
        assert_eq!(state.entries["b.txt"].created_tick, t1 + 1);
        assert_eq!(state.entries["a.txt"].observed_tick, t1 + 1);
        assert_eq!(state.entries["a.txt"].created_tick, 1);

        fs::remove_file(root.join("b.txt")).unwrap();
        assert!(state.refresh());
        assert!(!state.entries["b.txt"].exists);
        assert_eq!(state.entries["b.txt"].observed_tick, t1 + 2);

        fs::remove_dir_all(&root).ok();
    }
}
