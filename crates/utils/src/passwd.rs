//! Passwd helpers (C `get_user_name` / `set_home_env`).

use std::fs;

/// C `get_user_name` — look up `uid` in `/etc/passwd`; empty string on miss.
pub fn get_user_name(uid: u32) -> String {
    passwd_field(uid, PasswdField::Name).unwrap_or_default()
}

/// C `set_home_env` home directory lookup (without mutating the environment).
pub fn home_for_uid(uid: u32) -> Option<String> {
    passwd_field(uid, PasswdField::Home)
}

enum PasswdField {
    Name,
    Home,
}

fn passwd_field(uid: u32, field: PasswdField) -> Option<String> {
    let data = fs::read_to_string("/etc/passwd").ok()?;
    for line in data.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let Ok(id) = parts.next()?.parse::<u32>() else {
            continue;
        };
        if id != uid {
            continue;
        }
        let _gid = parts.next()?;
        let _gecos = parts.next()?;
        let home = parts.next()?;
        return Some(match field {
            PasswdField::Name => name.to_string(),
            PasswdField::Home => home.to_string(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_name_or_empty() {
        // Host-dependent: either resolves `root` or returns "".
        let name = get_user_name(0);
        assert!(name.is_empty() || name == "root", "unexpected: {name}");
    }
}
