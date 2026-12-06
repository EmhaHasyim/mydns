//! Config file loader (§6 spec): TOML kecil buatan sendiri, cukup untuk
//! bentuk persis §6 — `[[upstreams]]` berulang + `[keepalive]`.
//!
//! ponytail: tanpa `serde`/`toml`. File ini hanya membaca 6 key string/int
//! yang dikenal; key tak dikenal *ditolak* (error berbaris), baris tak
//! dikenal = error.
//! Upgrade path: crate `toml` bila config pengguna nyata butuh fitur penuh.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

// Proto tinggal di upstream.rs (Task 3); re-export agar pemanggil config
// tidak perlu dua path import.
pub use crate::upstream::Proto;

#[derive(Debug)]
pub enum CfgError {
    Io(String),
    /// Line number (1-indexed) + human-readable reason.
    Parse(usize, String),
}

impl std::fmt::Display for CfgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CfgError::Io(m) => write!(f, "config io: {m}"),
            CfgError::Parse(line, m) => write!(f, "config line {line}: {m}"),
        }
    }
}
impl std::error::Error for CfgError {}

/// ponytail: UpstreamCfg dibangun di sini (Task 4); root_store diisi pemanggil
/// (Task 6 pool) dengan webpki-roots — config adalah data murni.
pub struct Config {
    pub upstreams: Vec<crate::upstream::UpstreamCfg>,
    pub keepalive_interval: Duration,
    /// Local listen address for UDP+TCP (`[server] bind`, §6). Default
    /// `127.0.0.1:53`; tests use `127.0.0.1:0` for an ephemeral port.
    /// Validated as a `SocketAddr` at load time — no silent fallback later.
    pub bind_addr: SocketAddr,
}

pub fn load(path: &Path) -> Result<Config, CfgError> {
    let text = std::fs::read_to_string(path).map_err(|e| CfgError::Io(e.to_string()))?;
    load_str(&text)
}

pub fn load_str(text: &str) -> Result<Config, CfgError> {
    let mut upstreams: Vec<PendingUpstream> = Vec::new();
    let mut keepalive_secs: u64 = 30; // §7 spec default
    let mut bind_addr: SocketAddr = "127.0.0.1:53".parse().expect("static default bind");
    enum Section {
        Upstream(PendingUpstream),
        Keepalive,
        Server,
    }
    let mut section: Option<Section> = None;

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[upstreams]]" {
            if let Some(Section::Upstream(p)) = section.take() {
                upstreams.push(p);
            }
            section = Some(Section::Upstream(PendingUpstream {
                line: line_no,
                ..Default::default()
            }));
            continue;
        }
        if line == "[keepalive]" {
            if let Some(Section::Upstream(p)) = section.take() {
                upstreams.push(p);
            }
            section = Some(Section::Keepalive);
            continue;
        }
        if line == "[server]" {
            if let Some(Section::Upstream(p)) = section.take() {
                upstreams.push(p);
            }
            section = Some(Section::Server);
            continue;
        }
        let (key, value) = parse_kv(line).ok_or_else(|| {
            CfgError::Parse(line_no, format!("expected key = value, got: {line:?}"))
        })?;
        match &mut section {
            Some(Section::Upstream(p)) => {
                set_upstream_field(p, key, value).map_err(|m| CfgError::Parse(line_no, m))?;
            }
            Some(Section::Keepalive) => {
                if key == "interval_secs" {
                    keepalive_secs = parse_u64(value).ok_or_else(|| {
                        CfgError::Parse(line_no, "interval_secs must be an integer".into())
                    })?;
                } else {
                    return Err(CfgError::Parse(
                        line_no,
                        format!("unknown keepalive key: {key:?}"),
                    ));
                }
            }
            Some(Section::Server) => {
                if key == "bind" {
                    let raw = unquote(value).ok_or_else(|| {
                        CfgError::Parse(line_no, "bind must be a quoted string".into())
                    })?;
                    bind_addr = raw.parse().map_err(|_| {
                        CfgError::Parse(line_no, format!("bind must be host:port, got: {raw:?}"))
                    })?;
                } else {
                    return Err(CfgError::Parse(
                        line_no,
                        format!("unknown server key: {key:?}"),
                    ));
                }
            }
            None => {
                return Err(CfgError::Parse(
                    line_no,
                    format!("key outside any section: {key:?}"),
                ))
            }
        }
    }
    if let Some(Section::Upstream(p)) = section.take() {
        upstreams.push(p);
    }

    if upstreams.is_empty() {
        return Err(CfgError::Parse(1, "no [[upstreams]] configured".into()));
    }
    let built = upstreams
        .into_iter()
        .map(|p| p.build())
        .collect::<Result<Vec<_>, CfgError>>()?;

    Ok(Config {
        upstreams: built,
        keepalive_interval: Duration::from_secs(keepalive_secs),
        bind_addr,
    })
}

#[derive(Default)]
struct PendingUpstream {
    /// Line of the `[[upstreams]]` header — errors point there, not line 0.
    line: usize,
    protocol: Option<Proto>,
    host: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    sni: Option<String>,
}

impl PendingUpstream {
    fn build(self) -> Result<crate::upstream::UpstreamCfg, CfgError> {
        let line = self.line;
        let protocol = self
            .protocol
            .ok_or_else(|| CfgError::Parse(line, "[[upstreams]] missing protocol".into()))?;
        let host = self
            .host
            .ok_or_else(|| CfgError::Parse(line, "[[upstreams]] missing host".into()))?;
        let host_is_ip = host.parse::<IpAddr>().is_ok();
        let sni = match self.sni {
            Some(s) => s,
            None if host_is_ip => {
                return Err(CfgError::Parse(
                    line,
                    "sni is required when host is an IP literal".into(),
                ))
            }
            None => host.clone(),
        };
        Ok(crate::upstream::UpstreamCfg {
            protocol,
            host,
            port: self.port.unwrap_or(443),
            path: self.path.unwrap_or_else(|| "/dns-query".into()),
            sni,
            addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
            // Filled by the pool (Task 6) with webpki-roots. Empty store =
            // "not yet configured"; DoT/DoH dial will fail loudly until then.
            root_store: std::sync::Arc::new(rustls::RootCertStore::empty()),
        })
    }
}

fn set_upstream_field(p: &mut PendingUpstream, key: &str, value: &str) -> Result<(), String> {
    match key {
        "protocol" => {
            let value = unquote(value).ok_or("protocol must be a quoted string")?;
            p.protocol = Some(match value.as_str() {
                "doh" => Proto::Doh,
                "doh3" => Proto::Doh3,
                "dot" => Proto::Dot,
                "doq" => Proto::Doq,
                other => return Err(format!("unknown protocol: {other:?}")),
            });
            Ok(())
        }
        "host" => {
            p.host = Some(unquote(value).ok_or("host must be a quoted string")?);
            Ok(())
        }
        "port" => {
            p.port = Some(
                value
                    .parse::<u16>()
                    .map_err(|_| "port must be an integer 0-65535".to_string())?,
            );
            Ok(())
        }
        "path" => {
            p.path = Some(unquote(value).ok_or("path must be a quoted string")?);
            Ok(())
        }
        "sni" => {
            p.sni = Some(unquote(value).ok_or("sni must be a quoted string")?);
            Ok(())
        }
        other => Err(format!("unknown upstream key: {other:?}")),
    }
}

/// `#` starts a comment only outside quotes (§6 examples use trailing comments).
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

fn parse_u64(v: &str) -> Option<u64> {
    v.trim().parse().ok()
}

// ---------------------------------------------------------------------------
// mydns-dns.txt: the free-form DNS list next to config.toml (spec
// 2026-12-06). One canonical URL per line; `#` comments and blank
// lines are ignored on read and never written back. config.toml is
// never touched by this code. A missing file = empty list (caller
// falls back to [[upstreams]] in TOML); a bad line = fail loud
// with its line number, like the TOML loader above.
// ---------------------------------------------------------------------------

/// `mydns-dns.txt` sibling of the given config path. A bare filename
/// stays in the current directory.
pub fn dns_list_path(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join("mydns-dns.txt"),
        _ => PathBuf::from("mydns-dns.txt"),
    }
}

pub fn load_dns_list(path: &Path) -> Result<Vec<crate::upstream::UpstreamCfg>, CfgError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CfgError::Io(e.to_string())),
    };
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Trailing comment = whitespace before `#` (`url # note`):
        // a URL token never contains a space, but `url#frag` must
        // reach the parser (which rejects fragments loud), not be
        // silently truncated to a valid-looking `url`.
        let entry = match line.find(" #") {
            Some(i) => line[..i].trim(),
            None => line,
        };
        if entry.is_empty() {
            continue;
        }
        let outcome =
            crate::upstream::parse_dns_url(entry).map_err(|m| CfgError::Parse(i + 1, m))?;
        out.push(outcome.cfg);
    }
    Ok(out)
}

/// Write canonical URLs atomically: `<path>.tmp` then rename, so a
/// crash mid-write never leaves a half file.
pub fn write_dns_list(path: &Path, cfgs: &[crate::upstream::UpstreamCfg]) -> Result<(), CfgError> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    let mut text = String::new();
    for c in cfgs {
        text.push_str(&crate::upstream::dns_url_for(c));
        text.push('\n');
    }
    std::fs::write(&tmp, text).map_err(|e| CfgError::Io(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| CfgError::Io(e.to_string()))?;
    Ok(())
}
