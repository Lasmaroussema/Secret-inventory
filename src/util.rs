//! Small helpers with no dependencies on the rest of SSI.

use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// Hex-encoded SHA-256, used for stable non-secret identities (occurrence keys, policy hashes).
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Short stable identifier derived from arbitrary text.
pub fn short_hash(text: &str, length: usize) -> String {
    sha256_hex(text.as_bytes())[..length].to_string()
}

/// Redact an identifier for storage: keeps 4 leading and 4 trailing characters
/// when it is long enough to stay unrecognizable, otherwise hides it completely.
pub fn redact(value: &str) -> String {
    let count = value.chars().count();
    if count <= 12 {
        return "*".repeat(count.max(4));
    }
    let head: String = value.chars().take(4).collect();
    let tail: String = value.chars().skip(count - 4).collect();
    format!("{head}{}{tail}", "*".repeat(4))
}

/// Truncate a fingerprint for display: `hmac-sha256:ab12cd34…`.
pub fn short_fingerprint(fingerprint: &str, length: usize) -> String {
    let digest = fingerprint.rsplit(':').next().unwrap_or(fingerprint);
    let kept: String = digest.chars().take(length).collect();
    format!("{kept}…")
}

/// Render a path with forward slashes on every platform.
pub fn to_forward_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Resolve `.` and `..` components without touching the filesystem.
///
/// A `..` that would climb above the start of a relative path is kept (it cannot
/// be resolved lexically), so callers can detect paths that escape their root.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                match result.components().next_back() {
                    // Never climb above a filesystem root or drive prefix.
                    Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                    Some(Component::ParentDir) | None => result.push(".."),
                    _ => {
                        result.pop();
                    }
                }
            }
            other => result.push(other.as_os_str()),
        }
    }
    if result.as_os_str().is_empty() {
        result.push(".");
    }
    result
}

/// Join `base` and `relative` and normalize the result lexically.
pub fn join_normalized(base: &Path, relative: &Path) -> PathBuf {
    if relative.is_absolute() {
        normalize_lexical(relative)
    } else {
        normalize_lexical(&base.join(relative))
    }
}

/// Path of `path` relative to `root`, with forward slashes. Returns `None` when
/// `path` is not below `root`.
pub fn relative_slashes(root: &Path, path: &Path) -> Option<String> {
    path.strip_prefix(root)
        .ok()
        .map(|relative| to_forward_slashes(relative))
}

/// Lowercase alphanumeric tokens of a name: `config.PROD-env.yaml` -> `config, prod, env, yaml`.
pub fn split_tokens(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut tokens = Vec::new();
    let mut current = String::new();
    for character in lower.chars() {
        if character.is_ascii_alphanumeric() {
            current.push(character);
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_keeps_only_edges() {
        assert_eq!(redact("AKIAIOSFODNN7EXAMPLE"), "AKIA****MPLE");
        assert_eq!(redact("admin"), "*****");
        assert_eq!(redact("ABCDEFGHIJKL"), "************");
        assert_eq!(redact("ABCDEFGHIJKLM"), "ABCD****JKLM");
    }

    #[test]
    fn lexical_normalization_resolves_dotdot() {
        let normalized = normalize_lexical(Path::new("/a/b/../c/./d"));
        assert_eq!(to_forward_slashes(&normalized), "/a/c/d");
        let above = normalize_lexical(Path::new("../x"));
        assert_eq!(to_forward_slashes(&above), "../x");
    }

    #[test]
    fn tokens_split_on_punctuation() {
        assert_eq!(
            split_tokens("config.PROD-env.yaml"),
            vec!["config", "prod", "env", "yaml"]
        );
        assert_eq!(split_tokens("DB_PASSWORD"), vec!["db", "password"]);
    }
}
