//! Parser for the Dockerfile / Containerfile subset the builder runs.
//! Unknown instructions parse as [`Instruction::Skip`].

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
    /// Parse `text`. Lines starting with `#` are comments; there are no
    /// inline comments.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let mut instructions = Vec::new();
        for (line_no, raw) in fold_continuations(text) {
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

/// Join lines ending in a single `\` with the next one. Returns each logical
/// line with the number of the physical line it starts on. A line ending in
/// `\\` is not continued.
fn fold_continuations(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 1usize;
    for (idx, line) in text.lines().enumerate() {
        if buf.is_empty() {
            start_line = idx + 1;
        }
        if line.ends_with('\\') && !line.ends_with("\\\\") {
            buf.push_str(line.trim_end_matches('\\').trim_end());
            buf.push(' ');
        } else {
            buf.push_str(line);
            out.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        out.push((start_line, buf));
    }
    out
}

/// Parse one non-empty, trimmed logical line.
fn parse_instruction(line: usize, raw: &str) -> Result<Instruction, ParseError> {
    let (keyword, rest) = raw
        .split_once(char::is_whitespace)
        .map_or((raw, ""), |(keyword, rest)| (keyword, rest.trim_start()));
    match keyword.to_ascii_uppercase().as_str() {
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

/// `FROM image [AS name]`.
fn parse_from(line: usize, rest: &str) -> Result<Instruction, ParseError> {
    let parts = split_ws(rest);
    let Some(image) = parts.first().cloned() else {
        return Err(ParseError::Line {
            line,
            message: "FROM requires an image".into(),
        });
    };
    let after_image = &parts[1..];
    let Some(at) = after_image
        .iter()
        .position(|p| p.eq_ignore_ascii_case("AS"))
    else {
        return Ok(Instruction::From {
            image,
            as_name: None,
        });
    };
    let Some(name) = after_image.get(at + 1) else {
        return Err(ParseError::Line {
            line,
            message: "FROM ... AS requires a name".into(),
        });
    };
    if !is_stage_name(name) {
        return Err(ParseError::Line {
            line,
            message: format!("invalid stage name `{name}`"),
        });
    }
    Ok(Instruction::From {
        image,
        as_name: Some(name.clone()),
    })
}

/// Docker's stage name rule, `[a-z][a-z0-9-_.]*` with either case. The
/// builder keeps each stage's snapshot in a directory named after it, so a
/// name must never be able to form a path.
fn is_stage_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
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

/// `ENV` / `LABEL` pairs: `KEY=VAL KEY2=VAL2`, or the legacy `KEY rest of
/// line` for one pair. Values are not unquoted.
fn parse_env(rest: &str) -> Result<Vec<(String, String)>, ParseError> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Ok(Vec::new());
    }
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

/// Exec form (`["a", "b"]`) as is; shell form as `/bin/sh -c "<text>"`.
fn parse_json_or_shell(rest: &str) -> Vec<String> {
    let rest = rest.trim();
    if rest.starts_with('[')
        && let Ok(v) = serde_json::from_str::<Vec<String>>(rest)
    {
        return v;
    }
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
    fn continuations_and_comments() {
        let df = Dockerfile::parse("# c\nFROM a\nRUN x \\\n  y\nRUN z\\\\\nRUN w\n").unwrap();
        assert_eq!(
            df.instructions[1..],
            [
                Instruction::Run("x   y".into()),
                Instruction::Run("z\\\\".into()),
                Instruction::Run("w".into()),
            ]
        );
        assert_eq!(Dockerfile::parse("# only\n\n"), Err(ParseError::Empty));
        assert!(matches!(
            Dockerfile::parse("FROM a AS"),
            Err(ParseError::Line { line: 1, .. })
        ));
    }

    #[test]
    fn stage_names_cannot_form_paths() {
        for bad in ["a/../../victim", "../x", "/tmp/x", ".x", "-x", "a:b"] {
            assert!(
                matches!(
                    Dockerfile::parse(&format!("FROM img AS {bad}")),
                    Err(ParseError::Line { line: 1, .. })
                ),
                "{bad}"
            );
        }
        let df = Dockerfile::parse("FROM img AS Build-1.x_y").unwrap();
        assert_eq!(
            df.instructions,
            [Instruction::From {
                image: "img".into(),
                as_name: Some("Build-1.x_y".into()),
            }]
        );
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
