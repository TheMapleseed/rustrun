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

        let parts: Vec<&str> = spec.split(':').collect();
        match parts.as_slice() {
            [c] => {
                let p: u16 = c
                    .parse()
                    .map_err(|_| NetError::BadPublish(spec.to_string()))?;
                Ok(Self {
                    host_ip: None,
                    host_port: p,
                    container_port: p,
                    protocol,
                })
            }
            [h, c] => {
                let host_port: u16 = h
                    .parse()
                    .map_err(|_| NetError::BadPublish(spec.to_string()))?;
                let container_port: u16 = c
                    .parse()
                    .map_err(|_| NetError::BadPublish(spec.to_string()))?;
                Ok(Self {
                    host_ip: None,
                    host_port,
                    container_port,
                    protocol,
                })
            }
            [ip, h, c] => {
                let host_ip: IpAddr = ip
                    .parse()
                    .map_err(|_| NetError::BadPublish(spec.to_string()))?;
                let host_port: u16 = h
                    .parse()
                    .map_err(|_| NetError::BadPublish(spec.to_string()))?;
                let container_port: u16 = c
                    .parse()
                    .map_err(|_| NetError::BadPublish(spec.to_string()))?;
                Ok(Self {
                    host_ip: Some(host_ip),
                    host_port,
                    container_port,
                    protocol,
                })
            }
            _ => Err(NetError::BadPublish(spec.to_string())),
        }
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
