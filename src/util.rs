use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn short_hash(text: &str, length: usize) -> String {
    sha256_hex(text.as_bytes())[..length].to_string()
}

pub fn redact(value: &str) -> String {
    let count = value.chars().count();
    if count <= 12 {
        return "*".repeat(count.max(4));
    }
    let head: String = value.chars().take(4).collect();
    let tail: String = value.chars().skip(count - 4).collect();
    format!("{head}{}{tail}", "*".repeat(4))
}

pub fn short_fingerprint(fingerprint: &str, length: usize) -> String {
    let digest = fingerprint.rsplit(':').next().unwrap_or(fingerprint);
    let kept: String = digest.chars().take(length).collect();
    format!("{kept}…")
}

pub fn to_forward_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                match result.components().next_back() {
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

pub fn join_normalized(base: &Path, relative: &Path) -> PathBuf {
    if relative.is_absolute() {
        normalize_lexical(relative)
    } else {
        normalize_lexical(&base.join(relative))
    }
}

pub fn relative_slashes(root: &Path, path: &Path) -> Option<String> {
    path.strip_prefix(root)
        .ok()
        .map(|relative| to_forward_slashes(relative))
}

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
