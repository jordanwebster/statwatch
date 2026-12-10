//! Drop-in Watchman CLI and auto-spawning daemon launcher.

use crate::bser::{self, Encoding, Value};
use crate::server;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct CliOpts {
    sock_path: PathBuf,
    output_encoding: Encoding,
    no_spawn: bool,
    json_stdin: bool,
    foreground: bool,
    args: Vec<String>,
}

pub fn default_sock_path() -> PathBuf {
    if let Ok(sock) = env::var("WATCHMAN_SOCK")
        && !sock.is_empty()
    {
        return PathBuf::from(sock);
    }
    if let Ok(home) = env::var("HOME") {
        #[cfg(target_os = "macos")]
        {
            return PathBuf::from(home).join("Library/Caches/statwatch/sock");
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Ok(xdg) = env::var("XDG_RUNTIME_DIR") {
                if !xdg.is_empty() {
                    return PathBuf::from(xdg).join("statwatch/sock");
                }
            }
            return PathBuf::from(home).join(".cache/statwatch/sock");
        }
    }
    let uid = unsafe { libc::getuid() };
    env::temp_dir().join(format!("statwatch-{uid}.sock"))
}

fn parse_encoding(s: &str) -> Result<Encoding, String> {
    match s {
        "json" => Ok(Encoding::Json),
        "bser" | "bser-v1" => Ok(Encoding::BserV1),
        "bser-v2" => Ok(Encoding::BserV2 { capabilities: 0 }),
        other => Err(format!("unsupported encoding '{other}'")),
    }
}

fn parse_args(raw: Vec<String>) -> Result<CliOpts, String> {
    let mut sock_path = default_sock_path();
    let mut output_encoding = Encoding::Json;
    let mut no_spawn = false;
    let mut json_stdin = false;
    let mut foreground = false;
    let mut rest = Vec::new();

    let mut i = 0;
    while i < raw.len() {
        let arg = &raw[i];
        if !rest.is_empty() {
            rest.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            rest.extend(raw[i + 1..].iter().cloned());
            break;
        }
        if arg == "--no-spawn" || arg == "-n" {
            no_spawn = true;
        } else if arg == "--no-pretty" || arg == "--no-save-state" || arg == "--persistent" {
            // Accepted for Watchman CLI compatibility.
        } else if arg == "--foreground" || arg == "-f" {
            foreground = true;
        } else if arg == "-j" || arg == "--json-command" {
            json_stdin = true;
        } else if let Some(val) = arg
            .strip_prefix("--sockname=")
            .or_else(|| arg.strip_prefix("--unix-listener-path="))
        {
            sock_path = PathBuf::from(val);
        } else if arg == "-u" || arg == "--sockname" || arg == "--unix-listener-path" {
            i += 1;
            let val = raw
                .get(i)
                .ok_or_else(|| format!("{arg} requires a path argument"))?;
            sock_path = PathBuf::from(val);
        } else if let Some(val) = arg.strip_prefix("--output-encoding=") {
            output_encoding = parse_encoding(val)?;
        } else if arg == "--output-encoding" {
            i += 1;
            let val = raw
                .get(i)
                .ok_or_else(|| "--output-encoding requires a value".to_string())?;
            output_encoding = parse_encoding(val)?;
        } else if arg.starts_with("--input-encoding=")
            || arg.starts_with("--server-encoding=")
            || arg.starts_with("--logfile=")
            || arg.starts_with("--pidfile=")
            || arg.starts_with("--statefile=")
        {
            // Accepted for Watchman CLI compatibility.
        } else if matches!(
            arg.as_str(),
            "--input-encoding"
                | "--server-encoding"
                | "--logfile"
                | "-o"
                | "--pidfile"
                | "--statefile"
        ) {
            i += 1; // skip value
        } else if arg == "-v" || arg == "--version" {
            rest.push("version".to_string());
        } else if arg == "-h" || arg == "--help" {
            rest.push("--help".to_string());
        } else if arg.starts_with('-') {
            return Err(format!("unknown option '{arg}'"));
        } else {
            rest.push(arg.clone());
        }
        i += 1;
    }

    Ok(CliOpts {
        sock_path,
        output_encoding,
        no_spawn,
        json_stdin,
        foreground,
        args: rest,
    })
}

/// Ensure a daemon is listening on `sock_path`, spawning one under an exclusive flock if needed.
pub fn ensure_daemon(sock_path: &Path) -> io::Result<()> {
    if UnixStream::connect(sock_path).is_ok() {
        return Ok(());
    }

    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let lock_path = sock_path.with_extension("lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;

    // Exclusive flock prevents concurrent callers from racing to spawn multiple daemons.
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // Double-check after acquiring the lock.
    if UnixStream::connect(sock_path).is_ok() {
        return Ok(());
    }

    let exe = env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.arg("serve")
        .arg("--sockname")
        .arg(sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Detach into its own session so terminal signals / SIGHUP don't kill the daemon.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if UnixStream::connect(sock_path).is_ok() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(io::Error::other(format!(
                "statwatch daemon exited early with {status} (socket path: {})",
                sock_path.display()
            )));
        }
        thread::sleep(Duration::from_millis(10));
    }

    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("timed out waiting for statwatch daemon on {}", sock_path.display()),
    ))
}

fn write_output(encoding: Encoding, val: &Value) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    match encoding {
        Encoding::Json => {
            let pretty = serde_json::to_string_pretty(&val.to_json())
                .map_err(io::Error::other)?;
            stdout.write_all(pretty.as_bytes())?;
            stdout.write_all(b"\n")?;
        }
        other => {
            let bytes = bser::encode_pdu(other, val);
            stdout.write_all(&bytes)?;
        }
    }
    stdout.flush()
}

pub fn run(raw_args: Vec<String>) -> i32 {
    let opts = match parse_args(raw_args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("statwatch: {e}");
            return 1;
        }
    };

    if opts.foreground || opts.args.first().map(String::as_str) == Some("serve") {
        // Allow `statwatch serve --sockname <path>` as well as `statwatch --sockname <path> serve`.
        let mut sock = opts.sock_path;
        let mut i = 1;
        while i < opts.args.len() {
            if let Some(val) = opts.args[i].strip_prefix("--sockname=") {
                sock = PathBuf::from(val);
            } else if opts.args[i] == "--sockname" || opts.args[i] == "-u" {
                i += 1;
                if let Some(val) = opts.args.get(i) {
                    sock = PathBuf::from(val);
                }
            }
            i += 1;
        }
        return match server::run_server(sock) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("statwatch serve: {e}");
                1
            }
        };
    }

    if opts.args.first().map(String::as_str) == Some("--help")
        || (!opts.json_stdin && opts.args.is_empty())
    {
        println!(
            "statwatch {} — zero-fd stat-crawling Watchman-protocol daemon\n\n\
             Usage:\n  \
               statwatch [OPTIONS] <COMMAND> [ARGS...]\n  \
               statwatch serve [--sockname PATH]\n\n\
             Commands:\n  \
               get-sockname | version | watch-project PATH | watch-del PATH |\n  \
               watch-del-all | watch-list | get-config PATH | clock PATH |\n  \
               shutdown-server | -j (JSON PDU on stdin)\n",
            server::VERSION
        );
        return 0;
    }

    // Build request PDU either from `-j` stdin or CLI positional args.
    let req = if opts.json_stdin {
        let mut buf = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut buf) {
            eprintln!("statwatch: failed to read stdin: {e}");
            return 1;
        }
        match serde_json::from_str::<serde_json::Value>(&buf) {
            Ok(v) => Value::from_json(v),
            Err(e) => {
                eprintln!("statwatch: invalid JSON on stdin: {e}");
                return 1;
            }
        }
    } else {
        Value::Array(opts.args.iter().map(|s| Value::str(s.as_str())).collect())
    };

    // Handle `version` locally when `--no-spawn` and daemon isn't running.
    let cmd_name = req
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str);

    if opts.no_spawn {
        if UnixStream::connect(&opts.sock_path).is_err() {
            if cmd_name == Some("version") {
                let mut resp = Value::object();
                resp.insert("version", Value::str(server::VERSION));
                let _ = write_output(opts.output_encoding, &resp);
                return 0;
            }
            let mut resp = Value::object();
            resp.insert("version", Value::str(server::VERSION));
            resp.insert(
                "error",
                Value::str(format!(
                    "unable to talk to statwatch on {} (--no-spawn)",
                    opts.sock_path.display()
                )),
            );
            let _ = write_output(opts.output_encoding, &resp);
            return 1;
        }
    } else if let Err(e) = ensure_daemon(&opts.sock_path) {
        eprintln!("statwatch: failed to start daemon: {e}");
        return 1;
    }

    let wire_enc = match opts.output_encoding {
        Encoding::Json => Encoding::BserV2 { capabilities: 0 },
        other => other,
    };

    match server::send_request(&opts.sock_path, &req, wire_enc) {
        Ok(resp) => {
            let has_err = resp.get("error").is_some();
            if let Err(e) = write_output(opts.output_encoding, &resp) {
                eprintln!("statwatch: failed to write output: {e}");
                return 1;
            }
            if has_err { 1 } else { 0 }
        }
        Err(e) => {
            eprintln!("statwatch: request failed: {e}");
            1
        }
    }
}
