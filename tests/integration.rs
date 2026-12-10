use statwatch::bser::{self, Encoding, Value};
use statwatch::server;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        % 1_000_000_000;
    // Use /tmp so AF_UNIX socket paths stay well under macOS's 104-byte sun_path limit.
    let dir = PathBuf::from(format!("/tmp/sw-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::canonicalize(dir).unwrap()
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_statwatch"))
}

struct DaemonGuard {
    sock: PathBuf,
    cleanup_dir: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = Command::new(bin())
            .args(["--no-spawn", "--sockname"])
            .arg(&self.sock)
            .arg("shutdown-server")
            .output();
        let _ = fs::remove_dir_all(&self.cleanup_dir);
    }
}

fn query(sock: &Path, root: &Path, spec: serde_json::Value) -> Value {
    let req = Value::Array(vec![
        Value::str("query"),
        Value::str(root.to_string_lossy().into_owned()),
        Value::from_json(spec),
    ]);
    server::send_request(sock, &req, Encoding::BserV2 { capabilities: 0 }).unwrap()
}

fn watch_project(sock: &Path, path: &Path) -> Value {
    let req = Value::Array(vec![
        Value::str("watch-project"),
        Value::str(path.to_string_lossy().into_owned()),
    ]);
    server::send_request(sock, &req, Encoding::BserV2 { capabilities: 0 }).unwrap()
}

fn file_map(resp: &Value) -> Vec<(String, String, bool, bool)> {
    let mut out: Vec<_> = resp
        .get("files")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f.get("name").unwrap().as_str().unwrap().to_string(),
                f.get("type").unwrap().as_str().unwrap().to_string(),
                f.get("exists").unwrap().as_bool().unwrap(),
                f.get("new").unwrap().as_bool().unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn cli_auto_spawn_bser_v2_and_concurrent_callers() {
    let dir = temp_dir("spawn");
    let sock = dir.join("sw.sock");
    let _guard = DaemonGuard {
        sock: sock.clone(),
        cleanup_dir: dir.clone(),
    };

    // 8 concurrent callers invoke `get-sockname` with `--output-encoding bser-v2` (Buck2's exact command).
    let sock_arc = Arc::new(sock.clone());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let s = sock_arc.clone();
            thread::spawn(move || {
                let out = Command::new(bin())
                    .args(["--sockname"])
                    .arg(&*s)
                    .args(["--output-encoding", "bser-v2", "get-sockname"])
                    .output()
                    .unwrap();
                assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
                let mut cur = Cursor::new(out.stdout);
                let (enc, val) = bser::read_pdu(&mut cur).unwrap().unwrap();
                assert_eq!(enc, Encoding::BserV2 { capabilities: 0 });
                assert_eq!(
                    val.get("sockname").unwrap().as_str().unwrap(),
                    s.to_string_lossy()
                );
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    // Shutdown cleanly.
    let out = Command::new(bin())
        .args(["--no-spawn", "--sockname"])
        .arg(&sock)
        .arg("shutdown-server")
        .output()
        .unwrap();
    assert!(out.status.success());

    // Cleanup handled by DaemonGuard::drop (shutdown-server before removing temp dir).
}

#[test]
fn full_mutation_matrix_and_config_reload() {
    let dir = temp_dir("mutations");
    let root = dir.join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("buck-out")).unwrap();
    fs::create_dir_all(root.join(".git/objects")).unwrap();
    fs::write(
        root.join(".watchmanconfig"),
        r#"{"watcher":"kqueue","ignore_dirs":["buck-out"]}"#,
    )
    .unwrap();
    fs::write(root.join("src/a.txt"), "hello").unwrap();
    fs::write(root.join("buck-out/gen.o"), "ignored").unwrap();
    fs::write(root.join(".git/objects/obj1"), "vcs-ignored").unwrap();

    let sock = dir.join("sw.sock");
    let _guard = DaemonGuard {
        sock: sock.clone(),
        cleanup_dir: dir.clone(),
    };

    let out = Command::new(bin())
        .args(["--sockname"])
        .arg(&sock)
        .arg("get-sockname")
        .output()
        .unwrap();
    assert!(out.status.success());

    // watch-project on subdirectory resolves parent root + relative_path.
    let wp = watch_project(&sock, &root.join("src"));
    assert_eq!(wp.get("watch").unwrap().as_str().unwrap(), root.to_string_lossy());
    assert_eq!(wp.get("relative_path").unwrap().as_str().unwrap(), "src");

    // get-config returns exact .watchmanconfig JSON (what amux's scripts/buck-config.py checks).
    let gc_out = Command::new(bin())
        .args(["--no-spawn", "--sockname"])
        .arg(&sock)
        .args(["get-config"])
        .arg(&root)
        .output()
        .unwrap();
    assert!(gc_out.status.success());
    let gc_json: serde_json::Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    assert_eq!(gc_json["config"]["watcher"], "kqueue");
    assert_eq!(gc_json["config"]["ignore_dirs"], serde_json::json!(["buck-out"]));

    // Initial Buck2-style query with c:0:0 + empty_on_fresh_instance -> fresh + empty.
    let q0 = query(
        &sock,
        &root,
        serde_json::json!({
            "since": "c:0:0",
            "expression": ["anyof", ["type", "f"], ["type", "d"], ["type", "l"]],
            "fields": ["name", "type", "exists", "new"],
            "empty_on_fresh_instance": true,
        }),
    );
    assert_eq!(q0.get("is_fresh_instance"), Some(&Value::Bool(true)));
    assert!(file_map(&q0).is_empty());
    let mut clock = q0.get("clock").unwrap().as_str().unwrap().to_string();

    let buck2_query = |since: &str| {
        query(
            &sock,
            &root,
            serde_json::json!({
                "since": since,
                "expression": ["anyof", ["type", "f"], ["type", "d"], ["type", "l"]],
                "fields": ["name", "type", "exists", "new"],
                "empty_on_fresh_instance": true,
            }),
        )
    };

    // Writes to ignored dirs & .git subdirs produce zero events.
    fs::write(root.join("buck-out/new.o"), "ignored").unwrap();
    fs::write(root.join(".git/objects/obj2"), "vcs-ignored").unwrap();
    let q = buck2_query(&clock);
    assert_eq!(q.get("is_fresh_instance"), Some(&Value::Bool(false)));
    assert!(file_map(&q).is_empty());
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    // 1. In-place same-size overwrite + new file + chmod.
    fs::write(root.join("src/a.txt"), "world").unwrap();
    fs::write(root.join("src/b.txt"), "brand new").unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/a.txt".into(), "f".into(), true, false)), "got {files:?}");
    assert!(files.contains(&("src/b.txt".into(), "f".into(), true, true)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    // 2. Atomic rename overwrite (editor save pattern).
    fs::write(root.join("src/.a.tmp"), "atomic").unwrap();
    fs::rename(root.join("src/.a.tmp"), root.join("src/a.txt")).unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/a.txt".into(), "f".into(), true, false)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    // 3. Mode change (chmod +x).
    let mut perms = fs::metadata(root.join("src/b.txt")).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(root.join("src/b.txt"), perms).unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/b.txt".into(), "f".into(), true, false)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    // 4. Delete file, then recreate it -> exists=false, then exists=true + new=true.
    fs::remove_file(root.join("src/b.txt")).unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/b.txt".into(), "f".into(), false, false)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    fs::write(root.join("src/b.txt"), "back again").unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/b.txt".into(), "f".into(), true, true)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    // 5. Replace file with directory containing a file.
    fs::remove_file(root.join("src/b.txt")).unwrap();
    fs::create_dir(root.join("src/b.txt")).unwrap();
    fs::write(root.join("src/b.txt/child.txt"), "nested").unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/b.txt".into(), "d".into(), true, true)), "got {files:?}");
    assert!(files.contains(&("src/b.txt/child.txt".into(), "f".into(), true, true)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    // 6. Create, retarget, delete symlink.
    symlink("a.txt", root.join("src/link")).unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/link".into(), "l".into(), true, true)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    fs::remove_file(root.join("src/link")).unwrap();
    symlink("a.txt-other", root.join("src/link")).unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/link".into(), "l".into(), true, false)), "got {files:?}");
    clock = q.get("clock").unwrap().as_str().unwrap().to_string();

    fs::remove_file(root.join("src/link")).unwrap();
    let q = buck2_query(&clock);
    let files = file_map(&q);
    assert!(files.contains(&("src/link".into(), "l".into(), false, false)), "got {files:?}");

    // Cleanup handled by DaemonGuard::drop (shutdown-server before removing temp dir).
}

#[test]
fn real_buck2_end_to_end() {
    // Locate buck2 via BUCK2_BIN or the standard amux tools cache; skip cleanly if absent.
    let buck2_bin: Option<PathBuf> = std::env::var_os("BUCK2_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            let home = std::env::var_os("HOME")?;
            let dir = PathBuf::from(home).join(".cache/amux/tools/buck2");
            let mut versions: Vec<_> = fs::read_dir(dir).ok()?.flatten().collect();
            versions.sort_by_key(|e| e.file_name());
            let cand = versions.last()?.path().join("buck2");
            cand.is_file().then_some(cand)
        });

    let Some(buck2) = buck2_bin else {
        eprintln!("skipping real_buck2_end_to_end: no buck2 binary found");
        return;
    };

    let dir = temp_dir("buck2-e2e");
    let proj = dir.join("proj");
    let fake_bin = dir.join("bin");
    let fake_home = dir.join("home");
    let sock = dir.join("sw.sock");
    let _guard = DaemonGuard {
        sock: sock.clone(),
        cleanup_dir: dir.clone(),
    };

    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    symlink(bin(), fake_bin.join("watchman")).unwrap();

    fs::write(proj.join(".buckroot"), "").unwrap();
    fs::write(
        proj.join(".watchmanconfig"),
        r#"{"watcher":"kqueue","ignore_dirs":["buck-out","ignored"]}"#,
    )
    .unwrap();
    fs::write(
        proj.join(".buckconfig"),
        "[cells]\n  root = .\n[buck2]\n  file_watcher = watchman\n[project]\n  ignore = buck-out, ignored\n",
    )
    .unwrap();
    fs::write(
        proj.join("defs.bzl"),
        r#"
def _copy_impl(ctx):
    out = ctx.actions.declare_output("out.txt")
    ctx.actions.copy_file(out, ctx.attrs.src)
    return [DefaultInfo(default_output = out)]

copy_file_rule = rule(
    impl = _copy_impl,
    attrs = {"src": attrs.source()},
)
"#,
    )
    .unwrap();
    fs::create_dir_all(proj.join("pkg")).unwrap();
    fs::write(
        proj.join("pkg/BUCK"),
        "load(\"//:defs.bzl\", \"copy_file_rule\")\ncopy_file_rule(name = \"a\", src = \"a.txt\")\n",
    )
    .unwrap();
    fs::write(proj.join("pkg/a.txt"), "v1\n").unwrap();
    fs::write(proj.join("pkg/b.txt"), "b1\n").unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let run_buck2 = |args: &[&str]| {
        Command::new(&buck2)
            .args(["--isolation-dir", "sw-e2e"])
            .args(args)
            .current_dir(&proj)
            .env("HOME", &fake_home)
            .env("PATH", &path_env)
            .env("WATCHMAN_SOCK", &sock)
            .output()
            .unwrap()
    };

    // Verify PATH drop-in `watchman --output-encoding bser-v2 get-sockname` auto-spawns daemon.
    let out = Command::new(fake_bin.join("watchman"))
        .args(["--output-encoding", "bser-v2", "get-sockname"])
        .env("WATCHMAN_SOCK", &sock)
        .output()
        .unwrap();
    assert!(out.status.success());

    let build_and_read = |stage: &str| -> String {
        let out = run_buck2(&["build", "//pkg:a", "--show-full-simple-output"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "stage '{stage}': buck2 build failed:\nstdout: {stdout}\nstderr: {stderr}"
        );
        let out_path = stdout.trim();
        fs::read_to_string(out_path).unwrap_or_else(|e| {
            panic!("stage '{stage}': failed to read buck2 output '{out_path}': {e}")
        })
    };

    let assert_file_status_clean = |paths: &[&str], stage: &str| {
        let mut args = vec!["debug", "file-status"];
        args.extend_from_slice(paths);
        let out = run_buck2(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "stage '{stage}': buck2 debug file-status failed:\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("No mismatches detected"),
            "stage '{stage}': expected no mismatches, got:\nstdout: {stdout}\nstderr: {stderr}"
        );
    };

    // Initial build starts buckd and populates Buck2's DICE cache.
    assert_eq!(build_and_read("initial"), "v1\n");
    assert_file_status_clean(&["pkg/a.txt", "pkg/b.txt", "pkg"], "initial");

    // 1. Modify a.txt in place (same byte length) -> buck2 MUST rebuild with new content.
    fs::write(proj.join("pkg/a.txt"), "v2\n").unwrap();
    assert_eq!(build_and_read("in-place same-size edit"), "v2\n");
    assert_file_status_clean(&["pkg/a.txt", "pkg/b.txt", "pkg"], "in-place same-size edit");

    // 2. Atomic rename overwrite of a.txt -> buck2 MUST rebuild with new content.
    fs::write(proj.join("pkg/.tmp"), "v3-longer\n").unwrap();
    fs::rename(proj.join("pkg/.tmp"), proj.join("pkg/a.txt")).unwrap();
    assert_eq!(build_and_read("atomic rename"), "v3-longer\n");
    assert_file_status_clean(&["pkg/a.txt", "pkg/b.txt", "pkg"], "atomic rename");

    // 3. Create new file c.txt and delete b.txt.
    fs::write(proj.join("pkg/c.txt"), "c1\n").unwrap();
    fs::remove_file(proj.join("pkg/b.txt")).unwrap();
    assert_file_status_clean(&["pkg/a.txt", "pkg/c.txt", "pkg"], "create and delete");

    // 4. Replace file c.txt with a directory containing d.txt.
    fs::remove_file(proj.join("pkg/c.txt")).unwrap();
    fs::create_dir(proj.join("pkg/c.txt")).unwrap();
    fs::write(proj.join("pkg/c.txt/d.txt"), "d1\n").unwrap();
    assert_file_status_clean(&["pkg/c.txt", "pkg/c.txt/d.txt", "pkg"], "file to dir");

    // 5. Symlink create & retarget.
    symlink("a.txt", proj.join("pkg/sym")).unwrap();
    assert_file_status_clean(&["pkg/sym", "pkg"], "symlink create");
    fs::remove_file(proj.join("pkg/sym")).unwrap();
    symlink("c.txt/d.txt", proj.join("pkg/sym")).unwrap();
    assert_file_status_clean(&["pkg/sym", "pkg"], "symlink retarget");

    // 6. chmod +x.
    let mut perms = fs::metadata(proj.join("pkg/a.txt")).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(proj.join("pkg/a.txt"), perms).unwrap();
    assert_file_status_clean(&["pkg/a.txt"], "chmod +x");

    // 7. Kill statwatch daemon mid-session, restart it, edit a.txt, verify Buck2 recovers cleanly!
    let _ = Command::new(bin())
        .args(["--no-spawn", "--sockname"])
        .arg(&sock)
        .arg("shutdown-server")
        .output();
    let out = Command::new(bin())
        .args(["--sockname"])
        .arg(&sock)
        .arg("get-sockname")
        .output()
        .unwrap();
    assert!(out.status.success());
    fs::write(proj.join("pkg/a.txt"), "after-restart\n").unwrap();
    assert_eq!(build_and_read("after statwatch restart"), "after-restart\n");
    assert_file_status_clean(&["pkg/a.txt", "pkg"], "after statwatch restart");

    let _ = run_buck2(&["kill"]);
    // Cleanup handled by DaemonGuard::drop (shutdown-server before removing temp dir).
}

#[test]
fn real_buck2_discovers_via_path_without_watchman_sock() {
    let buck2_bin: Option<PathBuf> = std::env::var_os("BUCK2_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            let home = std::env::var_os("HOME")?;
            let dir = PathBuf::from(home).join(".cache/amux/tools/buck2");
            let mut versions: Vec<_> = fs::read_dir(dir).ok()?.flatten().collect();
            versions.sort_by_key(|e| e.file_name());
            let cand = versions.last()?.path().join("buck2");
            cand.is_file().then_some(cand)
        });

    let Some(buck2) = buck2_bin else {
        return;
    };

    let dir = temp_dir("path");
    let proj = dir.join("p");
    let fake_bin = dir.join("b");
    let fake_home = dir.join("h");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    symlink(bin(), fake_bin.join("watchman")).unwrap();

    // The daemon will bind under fake_home/Library/Caches/statwatch/sock automatically.
    let expected_sock = if cfg!(target_os = "macos") {
        fake_home.join("Library/Caches/statwatch/sock")
    } else {
        fake_home.join(".cache/statwatch/sock")
    };
    let _guard = DaemonGuard {
        sock: expected_sock.clone(),
        cleanup_dir: dir.clone(),
    };

    fs::write(proj.join(".buckroot"), "").unwrap();
    fs::write(proj.join(".watchmanconfig"), r#"{"ignore_dirs":["buck-out"]}"#).unwrap();
    fs::write(
        proj.join(".buckconfig"),
        "[cells]\n  root = .\n[buck2]\n  file_watcher = watchman\n",
    )
    .unwrap();
    fs::write(
        proj.join("defs.bzl"),
        r#"
def _copy_impl(ctx):
    out = ctx.actions.declare_output("out.txt")
    ctx.actions.copy_file(out, ctx.attrs.src)
    return [DefaultInfo(default_output = out)]

copy_file_rule = rule(impl = _copy_impl, attrs = {"src": attrs.source()})
"#,
    )
    .unwrap();
    fs::write(
        proj.join("BUCK"),
        "load(\"//:defs.bzl\", \"copy_file_rule\")\ncopy_file_rule(name = \"t\", src = \"x.txt\")\n",
    )
    .unwrap();
    fs::write(proj.join("x.txt"), "one\n").unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let run_buck2 = |args: &[&str]| {
        Command::new(&buck2)
            .args(["--isolation-dir", "sw-path"])
            .args(args)
            .current_dir(&proj)
            .env("HOME", &fake_home)
            .env("PATH", &path_env)
            .env_remove("WATCHMAN_SOCK")
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap()
    };

    let out = run_buck2(&["build", "//:t", "--show-full-simple-output"]);
    assert!(
        out.status.success(),
        "buck2 build via PATH watchman failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(String::from_utf8_lossy(&out.stdout).trim()).unwrap(),
        "one\n"
    );
    assert!(expected_sock.exists(), "daemon should have auto-spawned at {}", expected_sock.display());

    fs::write(proj.join("x.txt"), "two\n").unwrap();
    let out = run_buck2(&["build", "//:t", "--show-full-simple-output"]);
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(String::from_utf8_lossy(&out.stdout).trim()).unwrap(),
        "two\n"
    );

    let _ = run_buck2(&["kill"]);
    // Cleanup handled by DaemonGuard::drop (shutdown-server before removing temp dir).
}

#[test]
fn concurrent_queries_are_linearizable() {
    let dir = temp_dir("lin");
    let root = dir.join("repo");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join(".watchmanconfig"), "{}").unwrap();
    for i in 0..200 {
        fs::write(root.join(format!("f{i}.txt")), format!("init-{i}")).unwrap();
    }

    let sock = dir.join("sw.sock");
    let _guard = DaemonGuard {
        sock: sock.clone(),
        cleanup_dir: dir.clone(),
    };
    let out = Command::new(bin())
        .args(["--sockname"])
        .arg(&sock)
        .arg("get-sockname")
        .output()
        .unwrap();
    assert!(out.status.success());

    let _ = watch_project(&sock, &root);
    let q0 = query(
        &sock,
        &root,
        serde_json::json!({"since": "c:0:0", "empty_on_fresh_instance": true, "fields": ["name", "type", "exists", "new"]}),
    );
    let base_clock = q0.get("clock").unwrap().as_str().unwrap().to_string();

    // Perform 10 sequential edits while concurrent readers hammer the same root;
    // every query started AFTER an edit MUST observe that edit.
    for step in 0..10 {
        let target = format!("f{step}.txt");
        fs::write(root.join(&target), format!("updated-{step}-{}", step * 17)).unwrap();

        let sock_arc = Arc::new(sock.clone());
        let root_arc = Arc::new(root.clone());
        let clock_arc = Arc::new(base_clock.clone());
        let target_arc = Arc::new(target.clone());

        let handles: Vec<_> = (0..6)
            .map(|_| {
                let (s, r, c, t) = (
                    sock_arc.clone(),
                    root_arc.clone(),
                    clock_arc.clone(),
                    target_arc.clone(),
                );
                thread::spawn(move || {
                    let q = query(
                        &s,
                        &r,
                        serde_json::json!({
                            "since": *c,
                            "fields": ["name", "type", "exists", "new"],
                        }),
                    );
                    let files = file_map(&q);
                    assert!(
                        files.iter().any(|(name, _, exists, _)| name == &*t && *exists),
                        "concurrent reader missed edit to {t}: {files:?}"
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    // Cleanup handled by DaemonGuard::drop (shutdown-server before removing temp dir).
}
