//! Minimal KDL compose-lite (`rustrun compose up|down|ps`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::EngineError;

#[derive(Debug, Clone)]
pub struct ComposeFile {
    pub services: Vec<ComposeService>,
}

#[derive(Debug, Clone)]
pub struct ComposeService {
    pub name: String,
    pub image: Option<String>,
    pub build: Option<String>,
    pub command: Vec<String>,
    pub ports: Vec<String>,
    pub volumes: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub depends_on: Vec<String>,
    pub network: Option<String>,
}

/// Parse a minimal compose KDL document.
///
/// ```kdl
/// service "web" {
///   image "alpine:latest"
///   command "/bin/sleep" "3600"
///   port "8080:80"
///   volume "data:/data"
///   env "FOO=bar"
///   depends_on "db"
/// }
/// ```
pub fn parse_kdl(text: &str) -> Result<ComposeFile, EngineError> {
    let mut services = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let t = strip_comment(line).trim().to_string();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("service ") {
            let name = parse_quoted_or_ident(rest.trim_start())
                .ok_or_else(|| EngineError::Msg(format!("bad service line: {t}")))?;
            // Expect `{` on same line or next.
            let mut body = String::new();
            if rest.contains('{')
                && let Some(idx) = t.find('{')
            {
                body.push_str(&t[idx + 1..]);
                body.push('\n');
            }
            let mut depth = 1isize;
            if !rest.contains('{') {
                // consume until {
                for l in lines.by_ref() {
                    let s = strip_comment(l);
                    if s.contains('{') {
                        depth = 1;
                        break;
                    }
                }
            } else {
                depth = t.matches('{').count() as isize - t.matches('}').count() as isize;
            }
            while depth > 0 {
                let Some(l) = lines.next() else {
                    return Err(EngineError::Msg("unterminated service block".into()));
                };
                depth += l.matches('{').count() as isize;
                depth -= l.matches('}').count() as isize;
                if depth > 0 {
                    body.push_str(l);
                    body.push('\n');
                }
            }
            services.push(parse_service_body(&name, &body)?);
        }
    }
    Ok(ComposeFile { services })
}

fn parse_service_body(name: &str, body: &str) -> Result<ComposeService, EngineError> {
    let mut svc = ComposeService {
        name: name.to_string(),
        image: None,
        build: None,
        command: Vec::new(),
        ports: Vec::new(),
        volumes: Vec::new(),
        environment: Vec::new(),
        depends_on: Vec::new(),
        network: None,
    };
    for line in body.lines() {
        let t = strip_comment(line).trim().to_string();
        if t.is_empty() || t == "}" {
            continue;
        }
        let (kw, rest) = split_kw(&t);
        match kw {
            "image" => svc.image = Some(unquote(rest)),
            "build" => svc.build = Some(unquote(rest)),
            "command" => svc.command = split_args(rest),
            "port" | "ports" => svc.ports.push(unquote(rest)),
            "volume" | "volumes" => svc.volumes.push(unquote(rest)),
            "env" | "environment" => {
                let v = unquote(rest);
                if let Some((k, val)) = v.split_once('=') {
                    svc.environment.push((k.to_string(), val.to_string()));
                }
            }
            "depends_on" => svc.depends_on.push(unquote(rest)),
            "network" => svc.network = Some(unquote(rest)),
            _ => {}
        }
    }
    Ok(svc)
}

fn strip_comment(line: &str) -> &str {
    line.split("//").next().unwrap_or(line)
}

fn parse_quoted_or_ident(s: &str) -> Option<String> {
    let s = s.trim();
    if s.starts_with('"') {
        return parse_kdl_quoted(s).map(|(v, _)| v);
    }
    let ident: String = s
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if ident.is_empty() { None } else { Some(ident) }
}

fn split_kw(line: &str) -> (&str, &str) {
    let mut it = line.splitn(2, char::is_whitespace);
    let kw = it.next().unwrap_or("");
    let rest = it.next().unwrap_or("").trim();
    (kw, rest)
}

fn unquote(s: &str) -> String {
    let s = s.trim().trim_end_matches('{').trim();
    if s.starts_with('"') {
        parse_kdl_quoted(s)
            .map(|(v, _)| v)
            .unwrap_or_else(|| s.to_string())
    } else {
        s.to_string()
    }
}

/// Parse a leading KDL `"…"` string with backslash escapes; returns the
/// decoded value and the number of bytes consumed (including quotes).
fn parse_kdl_quoted(s: &str) -> Option<(String, usize)> {
    let mut chars = s.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    while let Some((i, c)) = chars.next() {
        if escaped {
            match c {
                '\\' | '"' => out.push(c),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    // `\u{hhhh}` — consume until `}`.
                    if chars.next()?.1 != '{' {
                        return None;
                    }
                    let mut hex = String::new();
                    loop {
                        let (_, hc) = chars.next()?;
                        if hc == '}' {
                            break;
                        }
                        hex.push(hc);
                    }
                    let cp = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(cp)?);
                }
                _ => out.push(c),
            }
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => return Some((out, i + c.len_utf8())),
            other => out.push(other),
        }
    }
    None
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        if rest.starts_with('"') {
            let Some((v, n)) = parse_kdl_quoted(rest) else {
                break;
            };
            out.push(v);
            rest = rest[n..].trim_start();
            continue;
        }
        let end = rest
            .find(|c: char| c.is_whitespace())
            .unwrap_or(rest.len());
        out.push(rest[..end].to_string());
        rest = rest[end..].trim_start();
    }
    out
}

pub fn find_compose_file(dir: &Path) -> Option<PathBuf> {
    for name in [
        "compose.kdl",
        "rustrun-compose.kdl",
        "Compose.kdl",
        "compose.yaml",
        "compose.yml",
        "docker-compose.yml",
        "docker-compose.yaml",
    ] {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn load_compose(path: &Path) -> Result<ComposeFile, EngineError> {
    let text = fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(ext.as_str(), "yml" | "yaml") {
        let kdl = yaml_to_kdl(&text)?;
        return parse_kdl(&kdl);
    }
    parse_kdl(&text)
}

/// Translate a minimal `docker-compose.yml` subset into compose-lite KDL.
///
/// Supports top-level `services:` with `image`, `command`, `ports`, `volumes`,
/// `environment`, `depends_on`, `network_mode` / `networks` (first name).
pub fn yaml_to_kdl(yaml: &str) -> Result<String, EngineError> {
    let mut out = String::new();
    let mut in_services = false;
    let mut current: Option<String> = None;
    let mut body: Vec<String> = Vec::new();

    let flush = |name: &str, body: &[String], out: &mut String| {
        if name.is_empty() {
            return;
        }
        out.push_str(&format!("service \"{}\" {{\n", kdl_escape(name)));
        for line in body {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str("}\n");
    };

    for raw in yaml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        let t = line.trim();

        if indent == 0 && t.starts_with("services:") {
            in_services = true;
            continue;
        }
        if !in_services {
            continue;
        }
        if indent == 0 && !t.starts_with(' ') && t.ends_with(':') && t != "services:" {
            // left services block
            if let Some(name) = current.take() {
                flush(&name, &body, &mut out);
                body.clear();
            }
            in_services = false;
            continue;
        }

        if indent == 2 && t.ends_with(':') && !t.contains(' ') {
            if let Some(name) = current.take() {
                flush(&name, &body, &mut out);
                body.clear();
            }
            current = Some(t.trim_end_matches(':').to_string());
            continue;
        }

        if current.is_none() {
            continue;
        }

        if indent >= 4 {
            if let Some(rest) = t.strip_prefix("image:") {
                body.push(format!(
                    "  image \"{}\"",
                    kdl_escape(&unquote_yaml(rest.trim()))
                ));
            } else if let Some(rest) = t.strip_prefix("command:") {
                let cmd = unquote_yaml(rest.trim());
                if cmd.starts_with('[') {
                    // JSON-ish list: ["a","b"]
                    let inner = cmd.trim_matches(|c| c == '[' || c == ']');
                    let args: Vec<String> = inner
                        .split(',')
                        .map(|s| format!("\"{}\"", kdl_escape(&unquote_yaml(s.trim()))))
                        .collect();
                    body.push(format!("  command {}", args.join(" ")));
                } else {
                    body.push(format!("  command \"{}\"", kdl_escape(&cmd)));
                }
            } else if let Some(rest) = t.strip_prefix("network_mode:") {
                body.push(format!(
                    "  network \"{}\"",
                    kdl_escape(&unquote_yaml(rest.trim()))
                ));
            } else if t.starts_with("- ") && body.last().is_some_and(|l| l.contains("port ")) {
                // continuation handled below via ports: list
            } else if t == "ports:" || t == "volumes:" || t == "environment:" || t == "depends_on:"
            {
                // list header; items on following lines
                body.push(format!("  # {t}"));
            } else if let Some(item) = t.strip_prefix("- ") {
                let item = unquote_yaml(item.trim());
                if let Some(last) = body.last() {
                    if last.contains("# ports:") || last.trim_start().starts_with("port ") {
                        if last.contains("# ports:") {
                            body.pop();
                        }
                        body.push(format!("  port \"{}\"", kdl_escape(&item)));
                    } else if last.contains("# volumes:")
                        || last.trim_start().starts_with("volume ")
                    {
                        if last.contains("# volumes:") {
                            body.pop();
                        }
                        body.push(format!("  volume \"{}\"", kdl_escape(&item)));
                    } else if last.contains("# depends_on:")
                        || last.trim_start().starts_with("depends_on ")
                    {
                        if last.contains("# depends_on:") {
                            body.pop();
                        }
                        body.push(format!("  depends_on \"{}\"", kdl_escape(&item)));
                    } else if last.contains("# environment:")
                        || last.trim_start().starts_with("env ")
                    {
                        if last.contains("# environment:") {
                            body.pop();
                        }
                        body.push(format!("  env \"{}\"", kdl_escape(&item)));
                    }
                }
            } else if let Some((k, v)) = t.split_once(':')
                && body.last().is_some_and(|l| l.contains("# environment:"))
            {
                body.pop();
                body.push(format!(
                    "  env \"{}\"",
                    kdl_escape(&format!("{}={}", k.trim(), unquote_yaml(v.trim())))
                ));
            }
        }
    }
    if let Some(name) = current.take() {
        flush(&name, &body, &mut out);
    }
    if out.is_empty() {
        return Err(EngineError::Msg(
            "yaml compose: no services found (need top-level services:)".into(),
        ));
    }
    Ok(out)
}

fn unquote_yaml(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')) {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Escape a value for inclusion inside a KDL `"…"` string (S-A4).
///
/// Without this, YAML values containing `"`, `\`, or newlines can close the
/// string early and inject extra KDL nodes into the generated compose doc.
fn kdl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_compose() {
        let doc = r#"
service "web" {
  image "alpine:latest"
  command "/bin/echo" "hi"
  port "8080:80"
  volume "data:/data"
  env "FOO=bar"
}
"#;
        let f = parse_kdl(doc).unwrap();
        assert_eq!(f.services.len(), 1);
        assert_eq!(f.services[0].name, "web");
        assert_eq!(f.services[0].image.as_deref(), Some("alpine:latest"));
        assert_eq!(f.services[0].ports, vec!["8080:80"]);
    }

    #[test]
    fn yaml_to_kdl_basic() {
        let y = r#"
services:
  web:
    image: alpine:latest
    command: ["/bin/sleep", "10"]
    network_mode: host
    ports:
      - "8080:80"
"#;
        let k = yaml_to_kdl(y).unwrap();
        assert!(k.contains("service \"web\""));
        assert!(k.contains("image \"alpine:latest\""));
        assert!(k.contains("port \"8080:80\""));
        let f = parse_kdl(&k).unwrap();
        assert_eq!(f.services.len(), 1);
    }

    #[test]
    fn yaml_to_kdl_escapes_quotes_in_values() {
        // Without escaping, `image: 'alpine" } service "evil" { image "x'`
        // would close the KDL string and inject a second service node.
        let y = r#"
services:
  web:
    image: 'alpine" } service "evil" { image "x'
    environment:
      - 'FOO=bar" } env "INJECTED=1'
"#;
        let k = yaml_to_kdl(y).unwrap();
        assert!(
            k.contains("alpine\\\" } service \\\"evil\\\" { image \\\"x"),
            "image value must be escaped: {k}"
        );
        assert!(
            !k.contains("\nservice \"evil\""),
            "must not inject a sibling service node: {k}"
        );
        let f = parse_kdl(&k).unwrap();
        assert_eq!(f.services.len(), 1);
        assert_eq!(f.services[0].name, "web");
        assert_eq!(
            f.services[0].image.as_deref(),
            Some(r#"alpine" } service "evil" { image "x"#)
        );
    }

    #[test]
    fn kdl_escape_round_trips_controls() {
        assert_eq!(kdl_escape(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(kdl_escape("a\nb"), r#"a\nb"#);
    }
}
