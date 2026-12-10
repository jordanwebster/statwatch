//! Watchman-protocol Unix domain socket server with linearizable single-flight crawling.

use crate::bser::{self, Encoding, Value};
use crate::crawler::{self, RootState, TrackedEntry, WatchConfig};
use crate::expr::Expr;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const VERSION: &str = concat!("statwatch-", env!("CARGO_PKG_VERSION"));

const SUPPORTED_CAPABILITIES: &[&str] = &[
    "bser-v2",
    "relative_root",
    "clock-sync-timeout",
    "wildmatch",
    "wildmatch-multislash",
    "cmd-version",
    "cmd-watch-project",
    "cmd-watch",
    "cmd-watch-del",
    "cmd-watch-del-all",
    "cmd-watch-list",
    "cmd-get-config",
    "cmd-get-sockname",
    "cmd-clock",
    "cmd-query",
    "cmd-shutdown-server",
    "term-true",
    "term-false",
    "term-anyof",
    "term-allof",
    "term-not",
    "term-type",
    "term-exists",
    "term-empty",
    "term-name",
    "term-iname",
    "term-match",
    "term-imatch",
    "term-dirname",
    "term-idirname",
    "term-suffix",
    "field-name",
    "field-exists",
    "field-new",
    "field-type",
    "field-size",
    "field-mtime",
    "field-mtime_ms",
    "field-mtime_us",
    "field-mtime_ns",
    "field-ctime",
    "field-ctime_ms",
    "field-ctime_us",
    "field-ctime_ns",
    "field-mode",
    "field-ino",
    "field-dev",
    "field-uid",
    "field-gid",
    "field-nlink",
    "field-cclock",
    "field-oclock",
];

struct CrawlCoord {
    started_gen: u64,
    finished_gen: u64,
}

struct WatchedRoot {
    root: PathBuf,
    state: RwLock<RootState>,
    coord: Mutex<CrawlCoord>,
    crawl_done: Condvar,
    last_used_secs: AtomicU64,
}

impl WatchedRoot {
    fn new(root: PathBuf, instance_id: u64) -> Self {
        Self {
            state: RwLock::new(RootState::new(root.clone(), instance_id)),
            root,
            coord: Mutex::new(CrawlCoord {
                started_gen: 1,
                finished_gen: 1,
            }),
            crawl_done: Condvar::new(),
            last_used_secs: AtomicU64::new(now_secs()),
        }
    }

    fn touch(&self) {
        self.last_used_secs.store(now_secs(), Ordering::Relaxed);
    }

    /// Guarantee a crawl that started strictly after this call began has completed.
    /// Concurrent callers coalesce into at most one active crawl + one follow-up crawl.
    fn ensure_fresh(&self) -> Result<(), String> {
        self.touch();
        let mut coord = self.coord.lock().unwrap();
        let target_gen = coord.started_gen + 1;

        loop {
            if coord.finished_gen >= target_gen {
                return Ok(());
            }
            if coord.started_gen == coord.finished_gen {
                // We own the next crawl.
                coord.started_gen += 1;
                let my_gen = coord.started_gen;
                drop(coord);

                if !self.root.is_dir() {
                    let mut coord = self.coord.lock().unwrap();
                    coord.finished_gen = my_gen;
                    self.crawl_done.notify_all();
                    return Err(format!("root {} no longer exists", self.root.display()));
                }

                // Perform the refresh (write lock held only while updating RootState).
                // Snapshot config & crawl outside the state lock so readers are never stalled
                // during filesystem traversal.
                let config = {
                    let st = self.state.read().unwrap();
                    if st.config.is_stale(&self.root) {
                        WatchConfig::load(&self.root)
                    } else {
                        st.config.clone()
                    }
                };
                let scanned = crawler::crawl_tree(&self.root, &config);

                {
                    let mut st = self.state.write().unwrap();
                    st.config = config;
                    st.apply_scan(scanned);
                }

                let mut coord = self.coord.lock().unwrap();
                coord.finished_gen = my_gen;
                self.crawl_done.notify_all();
                return Ok(());
            }
            coord = self.crawl_done.wait(coord).unwrap();
        }
    }
}

pub struct ServerState {
    sock_path: PathBuf,
    roots: RwLock<HashMap<PathBuf, Arc<WatchedRoot>>>,
    next_instance_id: AtomicU64,
    shutdown: AtomicBool,
}

impl ServerState {
    pub fn new(sock_path: PathBuf) -> Self {
        let base_id = (now_secs() << 16) ^ (std::process::id() as u64);
        Self {
            sock_path,
            roots: RwLock::new(HashMap::new()),
            next_instance_id: AtomicU64::new(base_id.max(1)),
            shutdown: AtomicBool::new(false),
        }
    }

    fn get_or_watch(&self, root: &Path) -> Arc<WatchedRoot> {
        if let Some(existing) = self.roots.read().unwrap().get(root).cloned() {
            existing.touch();
            return existing;
        }
        let mut map = self.roots.write().unwrap();
        if let Some(existing) = map.get(root).cloned() {
            existing.touch();
            return existing;
        }
        let id = self.next_instance_id.fetch_add(1, Ordering::Relaxed);
        let watched = Arc::new(WatchedRoot::new(root.to_path_buf(), id));
        map.insert(root.to_path_buf(), watched.clone());
        watched
    }

    fn find_root(&self, path: &Path) -> Option<Arc<WatchedRoot>> {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let map = self.roots.read().unwrap();
        if let Some(r) = map.get(&canonical) {
            return Some(r.clone());
        }
        if let Some(r) = map.get(path) {
            return Some(r.clone());
        }
        None
    }

    fn reap_idle_roots(&self) {
        let now = now_secs();
        let mut to_remove = Vec::new();
        {
            let map = self.roots.read().unwrap();
            for (path, wr) in map.iter() {
                if !path.is_dir() {
                    to_remove.push(path.clone());
                    continue;
                }
                let idle_limit = wr
                    .state
                    .read()
                    .unwrap()
                    .config
                    .idle_reap_age_seconds
                    .unwrap_or(86_400);
                if idle_limit > 0 {
                    let last = wr.last_used_secs.load(Ordering::Relaxed);
                    if now.saturating_sub(last) >= idle_limit {
                        to_remove.push(path.clone());
                    }
                }
            }
        }
        if !to_remove.is_empty() {
            let mut map = self.roots.write().unwrap();
            for p in to_remove {
                map.remove(&p);
            }
        }
    }

    pub fn handle_request(&self, req: &Value) -> Value {
        let Some(arr) = req.as_array() else {
            return error_resp("request must be a JSON/BSER array");
        };
        let Some(cmd) = arr.first().and_then(Value::as_str) else {
            return error_resp("request command must be a string");
        };

        match cmd {
            "version" => self.cmd_version(arr),
            "get-sockname" => self.cmd_get_sockname(),
            "watch-project" => self.cmd_watch_project(arr),
            "watch" => self.cmd_watch(arr),
            "watch-del" => self.cmd_watch_del(arr),
            "watch-del-all" => self.cmd_watch_del_all(),
            "watch-list" => self.cmd_watch_list(),
            "get-config" => self.cmd_get_config(arr),
            "clock" => self.cmd_clock(arr),
            "query" => self.cmd_query(arr),
            "shutdown-server" => self.cmd_shutdown_server(),
            other => error_resp(&format!("unknown command '{other}'")),
        }
    }

    fn cmd_version(&self, arr: &[Value]) -> Value {
        let mut resp = base_resp();
        if let Some(opts) = arr.get(1) {
            let mut caps = Value::object();
            if let Some(req_caps) = opts.get("required").and_then(Value::as_array) {
                for c in req_caps {
                    if let Some(name) = c.as_str() {
                        let ok = SUPPORTED_CAPABILITIES.contains(&name);
                        caps.insert(name, Value::Bool(ok));
                        if !ok {
                            resp.insert(
                                "error",
                                Value::str(format!("client required capability '{name}' is not supported")),
                            );
                        }
                    }
                }
            }
            if let Some(opt_caps) = opts.get("optional").and_then(Value::as_array) {
                for c in opt_caps {
                    if let Some(name) = c.as_str() {
                        caps.insert(name, Value::Bool(SUPPORTED_CAPABILITIES.contains(&name)));
                    }
                }
            }
            resp.insert("capabilities", caps);
        }
        resp
    }

    fn cmd_get_sockname(&self) -> Value {
        let mut resp = base_resp();
        resp.insert("sockname", Value::str(self.sock_path.to_string_lossy().into_owned()));
        resp
    }

    fn cmd_watch_project(&self, arr: &[Value]) -> Value {
        let Some(path_str) = arr.get(1).and_then(Value::as_str) else {
            return error_resp("watch-project requires a path argument");
        };
        let (root, rel) = match crawler::resolve_project_root(Path::new(path_str)) {
            Ok(v) => v,
            Err(e) => return error_resp(&format!("unable to resolve root {path_str}: {e}")),
        };
        self.get_or_watch(&root);
        let mut resp = base_resp();
        resp.insert("watch", Value::str(root.to_string_lossy().into_owned()));
        resp.insert("watcher", Value::str("statwatch"));
        if let Some(r) = rel {
            resp.insert("relative_path", Value::str(r));
        }
        resp
    }

    fn cmd_watch(&self, arr: &[Value]) -> Value {
        let Some(path_str) = arr.get(1).and_then(Value::as_str) else {
            return error_resp("watch requires a path argument");
        };
        let canonical = match fs::canonicalize(path_str) {
            Ok(p) if p.is_dir() => p,
            Ok(p) => return error_resp(&format!("{} is not a directory", p.display())),
            Err(e) => return error_resp(&format!("unable to resolve root {path_str}: {e}")),
        };
        self.get_or_watch(&canonical);
        let mut resp = base_resp();
        resp.insert("watch", Value::str(canonical.to_string_lossy().into_owned()));
        resp.insert("watcher", Value::str("statwatch"));
        resp
    }

    fn cmd_watch_del(&self, arr: &[Value]) -> Value {
        let Some(path_str) = arr.get(1).and_then(Value::as_str) else {
            return error_resp("watch-del requires a path argument");
        };
        let canonical = fs::canonicalize(path_str).unwrap_or_else(|_| PathBuf::from(path_str));
        let mut map = self.roots.write().unwrap();
        let removed = map.remove(&canonical).is_some() || map.remove(Path::new(path_str)).is_some();
        let mut resp = base_resp();
        resp.insert("watch-del", Value::Bool(removed));
        resp.insert("root", Value::str(canonical.to_string_lossy().into_owned()));
        resp
    }

    fn cmd_watch_del_all(&self) -> Value {
        let mut map = self.roots.write().unwrap();
        let roots: Vec<Value> = map
            .keys()
            .map(|p| Value::str(p.to_string_lossy().into_owned()))
            .collect();
        map.clear();
        let mut resp = base_resp();
        resp.insert("roots", Value::Array(roots));
        resp
    }

    fn cmd_watch_list(&self) -> Value {
        let map = self.roots.read().unwrap();
        let mut roots: Vec<String> = map
            .keys()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        roots.sort();
        let mut resp = base_resp();
        resp.insert("roots", Value::Array(roots.into_iter().map(Value::str).collect()));
        resp
    }

    fn cmd_get_config(&self, arr: &[Value]) -> Value {
        let Some(path_str) = arr.get(1).and_then(Value::as_str) else {
            return error_resp("get-config requires a root path argument");
        };
        let Some(wr) = self.find_root(Path::new(path_str)) else {
            return error_resp(&format!("unable to resolve root {path_str}: directory is not watched"));
        };
        let config_json = {
            let mut st = wr.state.write().unwrap();
            if st.config.is_stale(&wr.root) {
                st.config = WatchConfig::load(&wr.root);
            }
            st.config.raw_json.clone()
        };
        let mut resp = base_resp();
        resp.insert("config", Value::from_json(config_json));
        resp
    }

    fn cmd_clock(&self, arr: &[Value]) -> Value {
        let Some(path_str) = arr.get(1).and_then(Value::as_str) else {
            return error_resp("clock requires a root path argument");
        };
        let wr = match self.find_root(Path::new(path_str)) {
            Some(wr) => wr,
            None => return error_resp(&format!("unable to resolve root {path_str}: directory is not watched")),
        };
        if let Err(e) = wr.ensure_fresh() {
            self.roots.write().unwrap().remove(&wr.root);
            return error_resp(&e);
        }
        let clock = wr.state.read().unwrap().clock_string();
        let mut resp = base_resp();
        resp.insert("clock", Value::str(clock));
        resp
    }

    fn cmd_query(&self, arr: &[Value]) -> Value {
        let Some(path_str) = arr.get(1).and_then(Value::as_str) else {
            return error_resp("query requires a root path argument");
        };
        let spec = arr.get(2);
        let wr = match self.find_root(Path::new(path_str)) {
            Some(wr) => wr,
            None => {
                // Auto-watch if valid dir? Watchman returns error if not watched; match Watchman.
                return error_resp(&format!(
                    "unable to resolve root {path_str}: directory is not watched"
                ));
            }
        };

        if let Err(e) = wr.ensure_fresh() {
            self.roots.write().unwrap().remove(&wr.root);
            return error_resp(&e);
        }

        let case_sensitive = spec
            .and_then(|s| s.get("case_sensitive"))
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let empty_on_fresh_instance = spec
            .and_then(|s| s.get("empty_on_fresh_instance"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let relative_root: Option<String> = spec
            .and_then(|s| s.get("relative_root"))
            .and_then(Value::as_str)
            .map(|s| s.trim_matches('/').to_string())
            .filter(|s| !s.is_empty());

        let expr = match spec.and_then(|s| s.get("expression")) {
            Some(v) => match Expr::parse(v, case_sensitive) {
                Ok(e) => Some(e),
                Err(msg) => return error_resp(&msg),
            },
            None => None,
        };

        let fields: Vec<String> = match spec.and_then(|s| s.get("fields")).and_then(Value::as_array) {
            Some(list) if !list.is_empty() => list
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => vec![
                "name".into(),
                "size".into(),
                "exists".into(),
                "type".into(),
                "new".into(),
            ],
        };

        let path_filters: Option<Vec<String>> = spec
            .and_then(|s| s.get("path"))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| match item {
                        Value::String(_) => item.as_str().map(|s| s.trim_matches('/').to_string()),
                        Value::Object(_) => item
                            .get("path")
                            .and_then(Value::as_str)
                            .map(|s| s.trim_matches('/').to_string()),
                        _ => None,
                    })
                    .collect()
            });

        let since_val = spec.and_then(|s| s.get("since"));

        let st = wr.state.read().unwrap();
        let clock = st.clock_string();

        let (is_fresh_instance, since_tick): (bool, Option<u64>) = match since_val {
            None => (true, None),
            Some(Value::String(_)) => {
                let s = since_val.unwrap().as_str().unwrap_or("");
                match st.parse_clock(s) {
                    Some(tick) => (false, Some(tick)),
                    None => (true, None),
                }
            }
            Some(_) => (true, None),
        };

        let mut files = Vec::new();
        if !(is_fresh_instance && empty_on_fresh_instance) {
            for (rel_path, entry) in &st.entries {
                if let Some(tick) = since_tick {
                    if entry.observed_tick <= tick {
                        continue;
                    }
                } else if !entry.exists {
                    continue;
                }

                let exposed_path: &str = match &relative_root {
                    None => rel_path.as_str(),
                    Some(prefix) => {
                        if rel_path.len() <= prefix.len()
                            || !rel_path.starts_with(prefix.as_str())
                            || rel_path.as_bytes().get(prefix.len()) != Some(&b'/')
                        {
                            continue;
                        }
                        &rel_path[prefix.len() + 1..]
                    }
                };

                if let Some(ref pf) = path_filters {
                    let matched = pf.iter().any(|p| {
                        p.is_empty()
                            || exposed_path == p
                            || (exposed_path.starts_with(p.as_str())
                                && exposed_path.as_bytes().get(p.len()) == Some(&b'/'))
                    });
                    if !matched {
                        continue;
                    }
                }

                if let Some(ref e) = expr
                    && !e.eval(exposed_path, entry)
                {
                    continue;
                }

                let is_new = match since_tick {
                    Some(tick) => entry.exists && entry.created_tick > tick,
                    None => entry.exists,
                };

                if fields.len() == 1 {
                    files.push(format_field(
                        &fields[0],
                        exposed_path,
                        entry,
                        is_new,
                        st.instance_id,
                    ));
                } else {
                    let mut obj = Value::object();
                    for f in &fields {
                        obj.insert(
                            f.clone(),
                            format_field(f, exposed_path, entry, is_new, st.instance_id),
                        );
                    }
                    files.push(obj);
                }
            }
        }

        let mut resp = base_resp();
        resp.insert("clock", Value::str(clock));
        resp.insert("is_fresh_instance", Value::Bool(is_fresh_instance));
        resp.insert("files", Value::Array(files));
        resp
    }

    fn cmd_shutdown_server(&self) -> Value {
        self.shutdown.store(true, Ordering::SeqCst);
        let mut resp = base_resp();
        resp.insert("shutdown-server", Value::Bool(true));
        resp
    }
}

fn format_field(
    field: &str,
    name: &str,
    entry: &TrackedEntry,
    is_new: bool,
    instance_id: u64,
) -> Value {
    match field {
        "name" => Value::str(name),
        "exists" => Value::Bool(entry.exists),
        "new" => Value::Bool(is_new),
        "type" => Value::str(entry.meta.file_type.as_watchman_str()),
        "size" => Value::Int(entry.meta.size as i64),
        "mode" => Value::Int(entry.meta.mode as i64),
        "ino" => Value::Int(entry.meta.ino as i64),
        "dev" => Value::Int(entry.meta.dev as i64),
        "uid" => Value::Int(entry.meta.uid as i64),
        "gid" => Value::Int(entry.meta.gid as i64),
        "nlink" => Value::Int(entry.meta.nlink as i64),
        "mtime" => Value::Int(entry.meta.mtime_sec),
        "mtime_ms" => Value::Int(
            entry
                .meta
                .mtime_sec
                .saturating_mul(1_000)
                .saturating_add(entry.meta.mtime_nsec / 1_000_000),
        ),
        "mtime_us" => Value::Int(
            entry
                .meta
                .mtime_sec
                .saturating_mul(1_000_000)
                .saturating_add(entry.meta.mtime_nsec / 1_000),
        ),
        "mtime_ns" => Value::Int(
            entry
                .meta
                .mtime_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(entry.meta.mtime_nsec),
        ),
        "ctime" => Value::Int(entry.meta.ctime_sec),
        "ctime_ms" => Value::Int(
            entry
                .meta
                .ctime_sec
                .saturating_mul(1_000)
                .saturating_add(entry.meta.ctime_nsec / 1_000_000),
        ),
        "ctime_us" => Value::Int(
            entry
                .meta
                .ctime_sec
                .saturating_mul(1_000_000)
                .saturating_add(entry.meta.ctime_nsec / 1_000),
        ),
        "ctime_ns" => Value::Int(
            entry
                .meta
                .ctime_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(entry.meta.ctime_nsec),
        ),
        "cclock" => Value::str(format!("c:{instance_id}:{}", entry.created_tick)),
        "oclock" => Value::str(format!("c:{instance_id}:{}", entry.observed_tick)),
        _ => Value::Null,
    }
}

fn base_resp() -> Value {
    let mut v = Value::object();
    v.insert("version", Value::str(VERSION));
    v
}

fn error_resp(msg: &str) -> Value {
    let mut v = base_resp();
    v.insert("error", Value::str(msg));
    v
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn handle_client(stream: UnixStream, state: Arc<ServerState>) {
    let Ok(write_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = write_half;

    loop {
        let (encoding, req) = match bser::read_pdu(&mut reader) {
            Ok(Some(v)) => v,
            Ok(None) => break,
            Err(_) => break,
        };

        let resp = state.handle_request(&req);
        let encoded = bser::encode_pdu(encoding, &resp);
        if writer.write_all(&encoded).is_err() || writer.flush().is_err() {
            break;
        }

        if state.shutdown.load(Ordering::SeqCst) {
            // Poke the listener so accept() wakes up immediately.
            let _ = UnixStream::connect(&state.sock_path);
            break;
        }
    }
}

/// Bind `sock_path` and run the Watchman-protocol server until `shutdown-server` or signal.
pub fn run_server(sock_path: PathBuf) -> io::Result<()> {
    // Cap rayon thread pool to keep simultaneous open dir fds <= 8 and avoid oversubscription.
    let threads = thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global();

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        // Only remove if stale (not actively accepting connections).
        if UnixStream::connect(&sock_path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("server already listening on {}", sock_path.display()),
            ));
        }
        let _ = fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)?;
    listener.set_nonblocking(false)?;
    let sock_ino = fs::symlink_metadata(&sock_path).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    });

    let state = Arc::new(ServerState::new(sock_path.clone()));

    // Background reaper wakes once a minute to release memory for deleted/idle watches
    // and exits if our listening socket was removed or replaced externally.
    let reaper_state = state.clone();
    thread::spawn(move || {
        while !reaper_state.shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(60));
            if reaper_state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let current_ino = fs::symlink_metadata(&reaper_state.sock_path)
                .ok()
                .map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    (m.dev(), m.ino())
                });
            if current_ino != sock_ino {
                reaper_state.shutdown.store(true, Ordering::SeqCst);
                std::process::exit(0);
            }
            reaper_state.reap_idle_roots();
        }
    });

    for incoming in listener.incoming() {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        match incoming {
            Ok(stream) => {
                let st = state.clone();
                thread::spawn(move || handle_client(stream, st));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let _ = fs::remove_file(&sock_path);
    Ok(())
}

/// Send a single request to an existing daemon over `sock_path`.
pub fn send_request(sock_path: &Path, req: &Value, encoding: Encoding) -> io::Result<Value> {
    let mut stream = UnixStream::connect(sock_path)?;
    let bytes = bser::encode_pdu(encoding, req);
    stream.write_all(&bytes)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    match bser::read_pdu(&mut reader)? {
        Some((_, val)) => Ok(val),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "daemon closed connection without response",
        )),
    }
}
