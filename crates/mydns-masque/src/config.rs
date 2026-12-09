//! Spike config for the CONNECT-IP client: a strict, line-based
//! `key = "value"` file (same house style as `mydns-core::config`), no
//! TOML/serde dependency.
//!
//! Values come from an enrolled WARP MASQUE device (e.g. usque's
//! `config.json`): `private_key` (P-256), `endpoint_v4`/`endpoint_h2_v4`
//! and `endpoint_pub_key`. PEM files are read as-is; relative paths are
//! resolved against the config file's directory.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
/// `:authority` of the CONNECT-IP request (usque uses the Access origin).
pub const DEFAULT_AUTHORITY: &str = "cloudflareaccess.com:443";
pub const DEFAULT_MTU: u16 = 1280;

#[derive(Debug)]
pub enum ConfigError {
    Io(String),
    /// Line number (1-indexed) + reason.
    Parse(usize, String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Io(m) => write!(f, "config io: {m}"),
            ConfigError::Parse(line, m) => write!(f, "config line {line}: {m}"),
        }
    }
}
impl std::error::Error for ConfigError {}

#[derive(Debug, Clone)]
pub struct MasqueConfig {
    /// TCP endpoint of the HTTP/2 MASQUE edge (usque `endpoint_h2_v4` + :443).
    pub endpoint: SocketAddr,
    pub sni: String,
    /// `:authority` sent in the CONNECT request.
    pub authority: String,
    /// PEM with the enrolled P-256 private key (`EC PRIVATE KEY`/`PRIVATE KEY`).
    pub private_key: PathBuf,
    /// PEM `PUBLIC KEY` the MASQUE edge certificate must match.
    pub endpoint_pub_key: PathBuf,
    /// Tunnel addresses assigned at enrollment (used as packet sources).
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub mtu: u16,
}

pub fn load(path: &Path) -> Result<MasqueConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io(e.to_string()))?;
    let base = path.parent().unwrap_or_else(|| Path::new(""));
    load_str(&text, base)
}

pub fn load_str(text: &str, base: &Path) -> Result<MasqueConfig, ConfigError> {
    let mut endpoint: Option<SocketAddr> = None;
    let mut sni: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut private_key: Option<PathBuf> = None;
    let mut endpoint_pub_key: Option<PathBuf> = None;
    let mut ipv4: Option<Ipv4Addr> = None;
    let mut ipv6: Option<Ipv6Addr> = None;
    let mut mtu: u16 = DEFAULT_MTU;

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = parse_kv(line).ok_or_else(|| {
            ConfigError::Parse(line_no, format!("expected key = value, got {line:?}"))
        })?;
        let quoted = || {
            unquote(value).ok_or_else(|| {
                ConfigError::Parse(line_no, format!("{key} must be a quoted string"))
            })
        };
        match key {
            "endpoint" => {
                endpoint = Some(quoted()?.parse().map_err(|_| {
                    ConfigError::Parse(line_no, format!("endpoint must be ip:port, got {value:?}"))
                })?)
            }
            "sni" => sni = Some(quoted()?),
            "authority" => authority = Some(quoted()?),
            "private_key" => private_key = Some(base.join(quoted()?)),
            "endpoint_pub_key" => endpoint_pub_key = Some(base.join(quoted()?)),
            "ipv4" => {
                ipv4 = Some(quoted()?.parse().map_err(|_| {
                    ConfigError::Parse(
                        line_no,
                        format!("ipv4 must be an IPv4 address, got {value:?}"),
                    )
                })?)
            }
            "ipv6" => {
                ipv6 = Some(quoted()?.parse().map_err(|_| {
                    ConfigError::Parse(
                        line_no,
                        format!("ipv6 must be an IPv6 address, got {value:?}"),
                    )
                })?)
            }
            "mtu" => {
                let n: u16 = value.parse().map_err(|_| {
                    ConfigError::Parse(line_no, "mtu must be an integer 1280-65535".into())
                })?;
                if n < 1280 {
                    return Err(ConfigError::Parse(
                        line_no,
                        format!("mtu {n} below the 1280 IPv6 minimum"),
                    ));
                }
                mtu = n;
            }
            other => {
                return Err(ConfigError::Parse(
                    line_no,
                    format!("unknown key {other:?}"),
                ))
            }
        }
    }

    Ok(MasqueConfig {
        endpoint: endpoint
            .ok_or_else(|| ConfigError::Parse(1, "missing required key endpoint".into()))?,
        sni: sni.unwrap_or_else(|| DEFAULT_SNI.to_string()),
        authority: authority.unwrap_or_else(|| DEFAULT_AUTHORITY.to_string()),
        private_key: private_key
            .ok_or_else(|| ConfigError::Parse(1, "missing required key private_key".into()))?,
        endpoint_pub_key: endpoint_pub_key
            .ok_or_else(|| ConfigError::Parse(1, "missing required key endpoint_pub_key".into()))?,
        ipv4,
        ipv6,
        mtu,
    })
}

fn strip_comment(line: &str) -> &str {
    let mut in_q = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_q = !in_q,
            '#' if !in_q => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_kv(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once('=')?;
    Some((k.trim(), v.trim()))
}

fn unquote(v: &str) -> Option<String> {
    let v = v.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        Some(v[1..v.len() - 1].to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
endpoint = "162.159.198.2:443"
private_key  = "warp-key.pem"   # enrolled P-256 key
endpoint_pub_key = "warp-endpoint.pem"
"#;

    #[test]
    fn minimal_config_uses_warp_defaults() {
        let cfg = load_str(MIN, Path::new("C:/cfg")).unwrap();
        assert_eq!(cfg.endpoint, "162.159.198.2:443".parse().unwrap());
        assert_eq!(cfg.sni, DEFAULT_SNI);
        assert_eq!(cfg.authority, DEFAULT_AUTHORITY);
        assert_eq!(cfg.private_key, PathBuf::from("C:/cfg/warp-key.pem"));
        assert_eq!(
            cfg.endpoint_pub_key,
            PathBuf::from("C:/cfg/warp-endpoint.pem")
        );
        assert_eq!(cfg.mtu, 1280);
        assert!(cfg.ipv4.is_none() && cfg.ipv6.is_none());
    }

    #[test]
    fn full_config_parses_addresses() {
        let text = MIN.to_string()
            + "sni = \"edge.example\"\nauthority = \"access.example:443\"\nipv4 = \"172.16.0.2\"\nipv6 = \"fd00::2\"\nmtu = 1400\n";
        let cfg = load_str(&text, Path::new("")).unwrap();
        assert_eq!(cfg.sni, "edge.example");
        assert_eq!(cfg.authority, "access.example:443");
        assert_eq!(cfg.ipv4, Some(Ipv4Addr::new(172, 16, 0, 2)));
        assert_eq!(cfg.ipv6, Some("fd00::2".parse().unwrap()));
        assert_eq!(cfg.mtu, 1400);
    }

    #[test]
    fn rejects_loudly() {
        let unknown = load_str("endpoint = \"1.2.3.4:443\"\nprivate_key = \"k\"\nendpoint_pub_key = \"p\"\nbogus = \"x\"\n", Path::new("")).unwrap_err();
        assert!(unknown.to_string().contains("unknown key"), "{unknown}");

        let missing = load_str(
            "private_key = \"k\"\nendpoint_pub_key = \"p\"\n",
            Path::new(""),
        )
        .unwrap_err();
        assert!(missing.to_string().contains("endpoint"), "{missing}");

        let bad_mtu = load_str(&(MIN.to_string() + "mtu = 1200\n"), Path::new("")).unwrap_err();
        assert!(bad_mtu.to_string().contains("1280"), "{bad_mtu}");

        let unquoted = load_str(
            "endpoint = 1.2.3.4:443\nprivate_key = \"k\"\nendpoint_pub_key = \"p\"\n",
            Path::new(""),
        )
        .unwrap_err();
        assert!(unquoted.to_string().contains("quoted"), "{unquoted}");
    }
}
