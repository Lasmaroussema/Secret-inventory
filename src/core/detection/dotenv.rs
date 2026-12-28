#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotenvLine {
    pub key: String,
    pub value: String,
    pub line: usize,
}

pub fn parse_dotenv(text: &str) -> Vec<DotenvLine> {
    let mut lines = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some((key, value)) = split_assignment(line) else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        {
            continue;
        }
        let value = unquote(value);
        if value.is_empty() {
            continue;
        }
        lines.push(DotenvLine {
            key: key.to_string(),
            value,
            line: index + 1,
        });
    }
    lines
}

pub fn looks_like_dotenv(text: &str) -> bool {
    let mut assignments = 0;
    let mut other = 0;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if split_assignment(line).is_some() {
            assignments += 1;
        } else {
            other += 1;
        }
    }
    assignments > 0 && assignments >= other * 2
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    for (index, character) in line.char_indices() {
        match character {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '=' if !in_single && !in_double => {
                return Some((&line[..index], &line[index + 1..]));
            }
            ':' if !in_single && !in_double => {
                let rest = line[index + 1..].trim_start();
                if rest.is_empty() {
                    return Some((&line[..index], ""));
                }
                if line[..index]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
                    && !rest.starts_with("//")
                {
                    return Some((&line[..index], rest));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    let bytes: Vec<char> = value.chars().collect();
    if bytes.len() >= 2 {
        let (first, last) = (bytes[0], bytes[bytes.len() - 1]);
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            let inner: String = bytes[1..bytes.len() - 1].iter().collect();
            return if first == '"' {
                unescape(&inner)
            } else {
                inner
            };
        }
    }
    match value.find(" #") {
        Some(index) => value[..index].trim_end().to_string(),
        None => value.to_string(),
    }
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quotes_exports_and_comments() {
        let text = "# comment\nDB_PASSWORD=hunter2\nexport API_KEY=\"sk-abc-123\"\nEMPTY=\nTOKEN='lit # not a comment'\nURL=http://x # trailing\n";
        let lines = parse_dotenv(text);
        let pairs: Vec<(&str, &str)> = lines
            .iter()
            .map(|l| (l.key.as_str(), l.value.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("DB_PASSWORD", "hunter2"),
                ("API_KEY", "sk-abc-123"),
                ("TOKEN", "lit # not a comment"),
                ("URL", "http://x"),
            ]
        );
        assert_eq!(lines[0].line, 2);
    }

    #[test]
    fn yaml_style_colon_is_supported() {
        let lines = parse_dotenv("PASSWORD: s3cret\n");
        assert_eq!(lines[0].value, "s3cret");
        assert_eq!(
            parse_dotenv("endpoint: https://api.example.com\n")[0].value,
            "https://api.example.com"
        );
    }

    #[test]
    fn recognizes_dotenv_content() {
        assert!(looks_like_dotenv("A=1\nB=2\n# c\n"));
        assert!(!looks_like_dotenv("just some text\nwith lines\n"));
    }
}
