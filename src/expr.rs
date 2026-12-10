//! Watchman query expression parser and evaluator.

use crate::bser::Value;
use crate::crawler::{FileType, TrackedEntry};

#[derive(Debug, Clone)]
pub enum Expr {
    True,
    False,
    AnyOf(Vec<Expr>),
    AllOf(Vec<Expr>),
    Not(Box<Expr>),
    Type(FileType),
    Exists,
    Empty,
    Name {
        patterns: Vec<String>,
        wholename: bool,
        case_sensitive: bool,
    },
    Match {
        pattern: String,
        wholename: bool,
        case_sensitive: bool,
    },
    Dirname {
        dir: String,
        case_sensitive: bool,
    },
    Suffix(Vec<String>),
}

impl Expr {
    pub fn parse(val: &Value, default_case_sensitive: bool) -> Result<Self, String> {
        let items = val
            .as_array()
            .ok_or_else(|| "expression must be an array".to_string())?;
        let term = items
            .first()
            .and_then(Value::as_str)
            .ok_or_else(|| "expression term must be a string".to_string())?;

        match term {
            "true" => Ok(Expr::True),
            "false" => Ok(Expr::False),
            "exists" => Ok(Expr::Exists),
            "empty" => Ok(Expr::Empty),
            "anyof" => {
                let mut subs = Vec::with_capacity(items.len().saturating_sub(1));
                for sub in &items[1..] {
                    subs.push(Expr::parse(sub, default_case_sensitive)?);
                }
                Ok(Expr::AnyOf(subs))
            }
            "allof" => {
                let mut subs = Vec::with_capacity(items.len().saturating_sub(1));
                for sub in &items[1..] {
                    subs.push(Expr::parse(sub, default_case_sensitive)?);
                }
                Ok(Expr::AllOf(subs))
            }
            "not" => {
                let sub = items
                    .get(1)
                    .ok_or_else(|| "'not' requires 1 sub-expression".to_string())?;
                Ok(Expr::Not(Box::new(Expr::parse(
                    sub,
                    default_case_sensitive,
                )?)))
            }
            "type" => {
                let t = items
                    .get(1)
                    .and_then(Value::as_str)
                    .ok_or_else(|| "'type' requires a string argument".to_string())?;
                let ft = FileType::from_watchman_str(t)
                    .ok_or_else(|| format!("unknown file type '{t}'"))?;
                Ok(Expr::Type(ft))
            }
            "name" | "iname" => {
                let case_sensitive = if term == "iname" {
                    false
                } else {
                    default_case_sensitive
                };
                let arg = items
                    .get(1)
                    .ok_or_else(|| format!("'{term}' requires a pattern argument"))?;
                let patterns = match arg {
                    Value::String(_) => vec![arg.as_str().unwrap_or_default().to_string()],
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    _ => return Err(format!("'{term}' pattern must be string or array")),
                };
                let wholename = items.get(2).and_then(Value::as_str) == Some("wholename");
                Ok(Expr::Name {
                    patterns,
                    wholename,
                    case_sensitive,
                })
            }
            "match" | "imatch" => {
                let case_sensitive = if term == "imatch" {
                    false
                } else {
                    default_case_sensitive
                };
                let pattern = items
                    .get(1)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("'{term}' requires a glob pattern"))?
                    .to_string();
                let wholename = items.get(2).and_then(Value::as_str) == Some("wholename");
                Ok(Expr::Match {
                    pattern,
                    wholename,
                    case_sensitive,
                })
            }
            "dirname" | "idirname" => {
                let case_sensitive = if term == "idirname" {
                    false
                } else {
                    default_case_sensitive
                };
                let dir = items
                    .get(1)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("'{term}' requires a directory argument"))?
                    .trim_matches('/')
                    .to_string();
                Ok(Expr::Dirname {
                    dir,
                    case_sensitive,
                })
            }
            "suffix" => {
                let arg = items
                    .get(1)
                    .ok_or_else(|| "'suffix' requires an argument".to_string())?;
                let suffixes = match arg {
                    Value::String(_) => vec![arg.as_str().unwrap_or_default().to_lowercase()],
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_lowercase)
                        .collect(),
                    _ => return Err("'suffix' argument must be string or array".to_string()),
                };
                Ok(Expr::Suffix(suffixes))
            }
            other => Err(format!("unsupported expression term '{other}'")),
        }
    }

    pub fn eval(&self, rel_path: &str, entry: &TrackedEntry) -> bool {
        match self {
            Expr::True => true,
            Expr::False => false,
            Expr::Exists => entry.exists,
            Expr::Empty => entry.exists && entry.meta.file_type == FileType::File && entry.meta.size == 0,
            Expr::Type(ft) => entry.meta.file_type == *ft,
            Expr::AnyOf(subs) => subs.iter().any(|e| e.eval(rel_path, entry)),
            Expr::AllOf(subs) => subs.iter().all(|e| e.eval(rel_path, entry)),
            Expr::Not(sub) => !sub.eval(rel_path, entry),
            Expr::Name {
                patterns,
                wholename,
                case_sensitive,
            } => {
                let target = if *wholename {
                    rel_path
                } else {
                    basename(rel_path)
                };
                patterns.iter().any(|p| eq_str(target, p, *case_sensitive))
            }
            Expr::Match {
                pattern,
                wholename,
                case_sensitive,
            } => {
                let target = if *wholename {
                    rel_path
                } else {
                    basename(rel_path)
                };
                glob_match(pattern, target, *case_sensitive)
            }
            Expr::Dirname {
                dir,
                case_sensitive,
            } => {
                if dir.is_empty() {
                    return true;
                }
                if rel_path.len() <= dir.len() {
                    return false;
                }
                let bytes = rel_path.as_bytes();
                bytes.get(dir.len()) == Some(&b'/')
                    && eq_str(&rel_path[..dir.len()], dir, *case_sensitive)
            }
            Expr::Suffix(suffixes) => {
                let base = basename(rel_path);
                let Some((_, ext)) = base.rsplit_once('.') else {
                    return false;
                };
                let ext_lower = ext.to_lowercase();
                suffixes.iter().any(|s| s == &ext_lower)
            }
        }
    }
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn eq_str(a: &str, b: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

/// Simple wildmatch-style glob supporting `*`, `?`, and `**`.
fn glob_match(pattern: &str, text: &str, case_sensitive: bool) -> bool {
    let p: Vec<char> = if case_sensitive {
        pattern.chars().collect()
    } else {
        pattern.to_lowercase().chars().collect()
    };
    let t: Vec<char> = if case_sensitive {
        text.chars().collect()
    } else {
        text.to_lowercase().chars().collect()
    };
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    // Simple memoized DP for `*` (non-slash), `**` (any chars incl. `/`), and `?` (non-slash).
    let (pn, tn) = (p.len(), t.len());
    let mut dp = vec![vec![false; tn + 1]; pn + 1];
    dp[pn][tn] = true;

    for pi in (0..pn).rev() {
        // Handle `**/` matching zero directory segments.
        if pi + 2 < pn && p[pi] == '*' && p[pi + 1] == '*' && p[pi + 2] == '/' {
            let (head, tail) = dp.split_at_mut(pi + 3);
            let dst = &mut head[pi];
            let src = &tail[0];
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                if s {
                    *d = true;
                }
            }
        }
        for ti in (0..=tn).rev() {
            if dp[pi][ti] {
                continue;
            }
            if p[pi] == '*' {
                let is_double = pi + 1 < pn && p[pi + 1] == '*';
                if is_double {
                    // `**` matches 0 chars (skip both stars) or 1+ of any char.
                    dp[pi][ti] = dp[pi + 2][ti] || (ti < tn && dp[pi][ti + 1]);
                } else {
                    // `*` matches 0 chars or 1+ non-slash chars.
                    dp[pi][ti] = dp[pi + 1][ti] || (ti < tn && t[ti] != '/' && dp[pi][ti + 1]);
                }
            } else if ti < tn && (p[pi] == '?' && t[ti] != '/' || p[pi] == t[ti]) {
                dp[pi][ti] = dp[pi + 1][ti + 1];
            }
        }
    }

    dp[0][0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crawler::FileMeta;

    fn dummy_entry(ft: FileType, exists: bool) -> TrackedEntry {
        TrackedEntry {
            meta: FileMeta {
                file_type: ft,
                size: 10,
                mode: 0o100644,
                ino: 1,
                dev: 1,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime_sec: 1,
                mtime_nsec: 0,
                ctime_sec: 1,
                ctime_nsec: 0,
            },
            exists,
            created_tick: 1,
            observed_tick: 1,
        }
    }

    #[test]
    fn buck2_default_expression_matches_files_dirs_symlinks() {
        let json = serde_json::json!(["anyof", ["type", "f"], ["type", "d"], ["type", "l"]]);
        let expr = Expr::parse(&Value::from_json(json), true).unwrap();
        assert!(expr.eval("a/b.rs", &dummy_entry(FileType::File, true)));
        assert!(expr.eval("a/b", &dummy_entry(FileType::Dir, true)));
        assert!(expr.eval("a/link", &dummy_entry(FileType::Symlink, false)));
        assert!(!expr.eval("a/sock", &dummy_entry(FileType::Socket, true)));
    }

    #[test]
    fn glob_and_suffix_expressions() {
        assert!(glob_match("*.rs", "main.rs", true));
        assert!(!glob_match("*.rs", "src/main.rs", true));
        assert!(glob_match("**/*.rs", "src/foo/main.rs", true));
        let suffix = Expr::parse(&Value::from_json(serde_json::json!(["suffix", "rs"])), true).unwrap();
        assert!(suffix.eval("crates/a/src/lib.rs", &dummy_entry(FileType::File, true)));
        assert!(!suffix.eval("crates/a/Cargo.toml", &dummy_entry(FileType::File, true)));
    }
}
