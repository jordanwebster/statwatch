# statwatch

A zero-file-descriptor, stat-crawling Watchman-protocol daemon for [Buck2](https://buck2.build/) on macOS.

## Why

On macOS, Buck2's file-watching options leave you with an awkward trade-off:

- **FSEvents (`notify` or Watchman's default watcher):** relies on `fseventsd`, which on long-uptime Macs can deliver events minutes late or drop them—causing Buck2 to build stale files or Watchman to time out waiting on sync cookies.
- **Watchman with `kqueue`:** bypasses `fseventsd`, but holds one open file descriptor per watched file and directory. On macOS, `FILE._file` in `<stdio.h>` is a 16-bit signed `short` (`32,767` max), so Watchman's `fopen()` calls fail with `EMFILE` ("Too many open files") once ~6–7 worktrees are watched—regardless of `ulimit -n` or `kern.maxfilesperproc`.

`statwatch` speaks Watchman's BSER v1/v2 and CLI protocols over a Unix domain socket, but instead of holding kernel watches, it runs a parallel `lstat` crawl when queried:

- **0 persistent file descriptors** between queries (and at most 8 directory fds during a crawl).
- **Zero dependence on `fseventsd`**—every edit completed before a query is guaranteed to be observed.
- **Fast on medium-sized repos:** ~5–15 ms per query on ~5,000 non-ignored files.
- **Linearizable single-flight coalescing:** concurrent Buck2 commands share crawls without ever missing an edit that completed before the query began.
- **Drop-in compatible with stock Buck2:** install as `watchman` on `PATH` or point `WATCHMAN_SOCK` at its socket. No Buck2 fork required.

## Install

```sh
cargo install --git https://github.com/jordanwebster/statwatch
```

### Drop-in replacement for Watchman (works on existing worktrees immediately)

```sh
# Stop stock Watchman if running
watchman shutdown-server || true

# Symlink statwatch as `watchman` ahead of /opt/homebrew/bin on PATH
# (or uninstall Homebrew's watchman first)
ln -sf ~/.cargo/bin/statwatch ~/.local/bin/watchman
```

The daemon auto-spawns on first `watchman get-sockname` (listening on `~/Library/Caches/statwatch/sock` on macOS) and automatically reloads `.watchmanconfig` whenever it changes on disk.

### Explicit socket (`WATCHMAN_SOCK`)

```sh
statwatch serve --sockname /path/to/statwatch.sock
WATCHMAN_SOCK=/path/to/statwatch.sock buck2 ...
```

## Supported Watchman surface

- **Wire encodings:** BSER v1, BSER v2, and newline-delimited JSON.
- **CLI flags:** `--output-encoding=json|bser|bser-v2`, `--no-spawn`, `--sockname`/`-u`, `-j`, `--foreground`, and standard compatibility flags.
- **Commands:** `get-sockname`, `version`, `watch-project`, `watch`, `watch-del`, `watch-del-all`, `watch-list`, `get-config`, `clock`, `query`, `shutdown-server`.
- **`.watchmanconfig`:** honors `ignore_dirs`, `ignore_vcs` (default `[".git", ".hg", ".svn"]`), and `idle_reap_age_seconds` (for releasing in-memory snapshots of idle trees).

## Limitations

`statwatch` is designed for repositories up to a few tens of thousands of non-ignored files (where a parallel `lstat` walk takes single-digit milliseconds). For monorepos with hundreds of thousands of files, use EdenFS or an event-driven watcher.

## License

MIT
