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
            if rest.contains('{') {
                if let Some(idx) = t.find('{') {
                    body.push_str(&t[idx + 1..]);
                    body.push('\n');
                }
            }
            let mut depth = 1isize;
            if !rest.contains('{') {
                // consume until {
                while let Some(l) = lines.next() {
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
    if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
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
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        inner.to_string()
    } else {
        s.to_string()
    }
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    for c in s.chars() {
        match c {
            '"' => in_q = !in_q,
            ch if ch.is_whitespace() && !in_q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            ch => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn find_compose_file(dir: &Path) -> Option<PathBuf> {
    for name in ["compose.kdl", "rustrun-compose.kdl", "Compose.kdl"] {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn load_compose(path: &Path) -> Result<ComposeFile, EngineError> {
    let text = fs::read_to_string(path)?;
    parse_kdl(&text)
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
}
