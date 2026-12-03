//! Port publish parsing (`-p` / `-P`).

use std::net::IpAddr;

use crate::error::NetError;

/// One published port mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortPublish {
    pub host_ip: Option<IpAddr>,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: Proto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

impl PortPublish {
    /// Parse Docker-style publish specs:
    /// `8080:80`, `127.0.0.1:8080:80`, `8080:80/udp`, `80` (host=container).
    pub fn parse(spec: &str) -> Result<Self, NetError> {
        let (spec, protocol) = if let Some((left, proto)) = spec.rsplit_once('/') {
            let protocol = match proto.to_ascii_lowercase().as_str() {
                "tcp" => Proto::Tcp,
                "udp" => Proto::Udp,
                _ => return Err(NetError::BadPublish(spec.to_string())),
            };
            (left, protocol)
        } else {
            (spec, Proto::Tcp)
        };

        let bad = || NetError::BadPublish(spec.to_string());
        let port = |s: &str| s.parse::<u16>().map_err(|_| bad());
        let (host_ip, host_port, container_port) =
            match spec.split(':').collect::<Vec<_>>().as_slice() {
                [both] => (None, port(both)?, port(both)?),
                [host, container] => (None, port(host)?, port(container)?),
                [ip, host, container] => (
                    Some(ip.parse::<IpAddr>().map_err(|_| bad())?),
                    port(host)?,
                    port(container)?,
                ),
                _ => return Err(bad()),
            };
        Ok(Self {
            host_ip,
            host_port,
            container_port,
            protocol,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic() {
        let p = PortPublish::parse("8080:80").unwrap();
        assert_eq!(p.host_port, 8080);
        assert_eq!(p.container_port, 80);
        assert_eq!(p.protocol, Proto::Tcp);
    }

    #[test]
    fn parse_udp_and_ip() {
        let p = PortPublish::parse("127.0.0.1:8080:80/udp").unwrap();
        assert_eq!(p.host_ip.unwrap().to_string(), "127.0.0.1");
        assert_eq!(p.protocol, Proto::Udp);
    }
}
