//! OCI `linux.personality`.

use crun_oci_spec::LinuxPersonality;

#[derive(Debug)]
pub enum PersonalityError {
    Message(String),
}

impl std::fmt::Display for PersonalityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PersonalityError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PersonalityError {}

/// Apply OCI personality domain (`LINUX` / `LINUX32`).
#[cfg(target_os = "linux")]
pub fn set_personality(p: &LinuxPersonality) -> Result<(), PersonalityError> {
    let domain = p
        .domain
        .as_deref()
        .ok_or_else(|| PersonalityError::Message("personality domain missing".into()))?;
    let persona = match domain {
        "LINUX" => libcrun_sys::PER_LINUX,
        "LINUX32" => libcrun_sys::PER_LINUX32,
        other => {
            return Err(PersonalityError::Message(format!(
                "unknown persona specified `{other}`"
            )));
        }
    };
    libcrun_sys::personality(persona)
        .map_err(|_| PersonalityError::Message(format!("personality to `{domain}`")))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_personality(_p: &LinuxPersonality) -> Result<(), PersonalityError> {
    Err(PersonalityError::Message(
        "personality requires Linux".into(),
    ))
}
