//! Dockerfile / Containerfile subset parser (M7.4.1).

use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("empty Dockerfile")]
    Empty,
    #[error("line {line}: {message}")]
    Line { line: usize, message: String },
}

/// One build instruction after line-continuation folding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instruction {
    From {
        image: String,
        as_name: Option<String>,
    },
    Run(String),
    Copy {
        sources: Vec<String>,
        dest: String,
        from: Option<String>,
    },
    Add {
        sources: Vec<String>,
        dest: String,
    },
    Env(Vec<(String, String)>),
    Workdir(PathBuf),
    User(String),
    Expose(Vec<String>),
    Entrypoint(Vec<String>),
    Cmd(Vec<String>),
    Label(Vec<(String, String)>),
    Arg {
        name: String,
        default: Option<String>,
    },
    /// Recognized but not yet executed (kept so files parse cleanly).
    Skip {
        keyword: String,
        raw: String,
    },
}

/// Parsed Dockerfile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dockerfile {
    pub instructions: Vec<Instruction>,
}

impl Dockerfile {
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let lines = fold_continuations(text);
        if lines
            .iter()
            .all(|(_, s)| s.is_empty() || s.starts_with('#'))
        {
            return Err(ParseError::Empty);
        }
        let mut instructions = Vec::new();
        for (line_no, raw) in lines {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            instructions.push(parse_instruction(line_no, trimmed)?);
        }
        if instructions.is_empty() {
            return Err(ParseError::Empty);
        }
        Ok(Self { instructions })
    }
}

fn fold_continuations(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 1usize;
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_line_comment_for_cont(line);
        if buf.is_empty() {
            start_line = line_no;
        }
        let cont = stripped.ends_with('\\')
            && !stripped.ends_with("\\\\")
            && !is_escaped_trailing_backslash(stripped);
        if cont {
            buf.push_str(stripped.trim_end_matches('\\').trim_end());
            buf.push(' ');
        } else {
            buf.push_str(stripped);
            out.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        out.push((start_line, buf));
    }
    out
}

fn is_escaped_trailing_backslash(s: &str) -> bool {
    // Odd number of trailing backslashes → last is escaped? Dockerfile uses
    // single `\` for continuation; treat even count as literal ending.
    let mut n = 0usize;
    for c in s.chars().rev() {
        if c == '\\' {
            n += 1;
        } else {
            break;
        }
    }
    n > 0 && n.is_multiple_of(2)
}

fn strip_line_comment_for_cont(line: &str) -> &str {
    // Do not strip `#` inside quotes for v1; full comment handling is enough
    // when `#` starts the line (handled later). Inline comments after
    // instructions are uncommon in our subset.
    line
}

fn parse_instruction(line: usize, raw: &str) -> Result<Instruction, ParseError> {
    let (kw, rest) = split_keyword(raw).ok_or_else(|| ParseError::Line {
        line,
        message: format!("cannot parse instruction: {raw}"),
    })?;
    let kw_up = kw.to_ascii_uppercase();
    match kw_up.as_str() {
        "FROM" => parse_from(line, rest),
        "RUN" => Ok(Instruction::Run(rest.trim().to_string())),
        "COPY" => parse_copy_like(line, rest, true),
        "ADD" => parse_copy_like(line, rest, false),
        "ENV" => Ok(Instruction::Env(parse_env(rest)?)),
        "WORKDIR" => {
            let p = rest.trim();
            if p.is_empty() {
                return Err(ParseError::Line {
                    line,
                    message: "WORKDIR requires a path".into(),
                });
            }
            Ok(Instruction::Workdir(PathBuf::from(p)))
        }
        "USER" => {
            let u = rest.trim();
            if u.is_empty() {
                return Err(ParseError::Line {
                    line,
                    message: "USER requires a value".into(),
                });
            }
            Ok(Instruction::User(u.to_string()))
        }
        "EXPOSE" => {
            let ports: Vec<String> = split_ws(rest);
            if ports.is_empty() {
                return Err(ParseError::Line {
                    line,
                    message: "EXPOSE requires ports".into(),
                });
            }
            Ok(Instruction::Expose(ports))
        }
        "ENTRYPOINT" => Ok(Instruction::Entrypoint(parse_json_or_shell(rest))),
        "CMD" => Ok(Instruction::Cmd(parse_json_or_shell(rest))),
        "LABEL" => Ok(Instruction::Label(parse_env(rest)?)),
        "ARG" => parse_arg(line, rest),
        other => Ok(Instruction::Skip {
            keyword: other.to_string(),
            raw: rest.to_string(),
        }),
    }
}

fn split_keyword(raw: &str) -> Option<(&str, &str)> {
    let mut chars = raw.char_indices();
    let start = chars.next()?.0;
    let mut end = start;
    for (i, c) in raw.char_indices() {
        if c.is_whitespace() {
            end = i;
            break;
        }
        end = i + c.len_utf8();
    }
    if end == start {
        return None;
    }
    let kw = &raw[start..end];
    let rest = raw[end..].trim_start();
    Some((kw, rest))
}

fn parse_from(line: usize, rest: &str) -> Result<Instruction, ParseError> {
    let parts = split_ws(rest);
    if parts.is_empty() {
        return Err(ParseError::Line {
            line,
            message: "FROM requires an image".into(),
        });
    }
    let image = parts[0].clone();
    let mut as_name = None;
    let mut i = 1;
    while i < parts.len() {
        if parts[i].eq_ignore_ascii_case("AS") {
            as_name = Some(
                parts
                    .get(i + 1)
                    .ok_or_else(|| ParseError::Line {
                        line,
                        message: "FROM ... AS requires a name".into(),
                    })?
                    .clone(),
            );
            break;
        }
        i += 1;
    }
    Ok(Instruction::From { image, as_name })
}

fn parse_copy_like(line: usize, rest: &str, is_copy: bool) -> Result<Instruction, ParseError> {
    let mut from = None;
    let mut tokens = Vec::new();
    for tok in split_ws(rest) {
        if let Some(v) = tok.strip_prefix("--from=") {
            from = Some(v.to_string());
        } else if tok.starts_with("--") {
            // ignore other flags for now (chown, chmod, link, …)
            continue;
        } else {
            tokens.push(tok);
        }
    }
    // At least one source must remain after taking the destination off the end.
    let Some(dest) = tokens.pop().filter(|_| !tokens.is_empty()) else {
        return Err(ParseError::Line {
            line,
            message: format!(
                "{} requires at least one source and a destination",
                if is_copy { "COPY" } else { "ADD" }
            ),
        });
    };
    if is_copy {
        Ok(Instruction::Copy {
            sources: tokens,
            dest,
            from,
        })
    } else {
        Ok(Instruction::Add {
            sources: tokens,
            dest,
        })
    }
}

fn parse_arg(line: usize, rest: &str) -> Result<Instruction, ParseError> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Err(ParseError::Line {
            line,
            message: "ARG requires a name".into(),
        });
    }
    if let Some((name, def)) = rest.split_once('=') {
        Ok(Instruction::Arg {
            name: name.trim().to_string(),
            default: Some(def.to_string()),
        })
    } else {
        Ok(Instruction::Arg {
            name: rest.to_string(),
            default: None,
        })
    }
}

fn parse_env(rest: &str) -> Result<Vec<(String, String)>, ParseError> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    // KEY=VAL KEY2=VAL2 form (also KEY VAL for single pair).
    if !rest.contains('=') {
        let mut parts = split_ws(rest);
        if parts.len() >= 2 {
            let k = parts.remove(0);
            let v = parts.join(" ");
            return Ok(vec![(k, v)]);
        }
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tok in split_ws(rest) {
        if let Some((k, v)) = tok.split_once('=') {
            out.push((k.to_string(), v.to_string()));
        }
    }
    Ok(out)
}

fn parse_json_or_shell(rest: &str) -> Vec<String> {
    let rest = rest.trim();
    if rest.starts_with('[')
        && let Ok(v) = serde_json::from_str::<Vec<String>>(rest)
    {
        return v;
    }
    // shell form → `/bin/sh -c …`
    vec!["/bin/sh".into(), "-c".into(), rest.to_string()]
}

fn split_ws(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic() {
        let df = Dockerfile::parse(
            r#"
FROM alpine:3.20 AS base
RUN echo hello \
    && true
ENV FOO=bar BAZ=qux
WORKDIR /app
COPY src/ /app/
CMD ["/app/run"]
"#,
        )
        .unwrap();
        assert!(matches!(
            &df.instructions[0],
            Instruction::From {
                image,
                as_name: Some(a)
            } if image == "alpine:3.20" && a == "base"
        ));
        assert!(matches!(&df.instructions[1], Instruction::Run(s) if s.contains("echo hello")));
        assert!(matches!(&df.instructions[2], Instruction::Env(e) if e.len() == 2));
        assert!(matches!(&df.instructions[5], Instruction::Cmd(c) if c == &["/app/run"]));
    }

    #[test]
    fn copy_from() {
        let df = Dockerfile::parse("FROM a\nCOPY --from=base /x /y\n").unwrap();
        assert!(matches!(
            &df.instructions[1],
            Instruction::Copy {
                from: Some(f),
                sources,
                dest
            } if f == "base" && sources == &["/x"] && dest == "/y"
        ));
    }
}
