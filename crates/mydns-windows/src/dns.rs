//! PowerShell bridge for Windows DNS (§7 spec Step 2). No new deps —
//! `std::process::Command` + `powershell.exe`, same pattern as the spec says.
//!
//! All functions return Err with the PowerShell output attached; callers
//! must never claim success silently on failure.

use std::process::Command;

fn run_ps(script: &str) -> Result<String, String> {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| format!("spawn powershell: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "powershell failed (exit {:?}): {stdout} {stderr}",
            out.status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Interface index of the IPv4 default route, e.g. `12`.
pub fn default_route_ifindex() -> Result<u32, String> {
    // Get-NetRoute for 0.0.0.0/0, pick the one with lowest route metric.
    let script = "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex";
    let s = run_ps(script)?;
    s.trim()
        .parse::<u32>()
        .map_err(|_| format!("unexpected ifindex output: {s:?}"))
}

/// Current DNS servers on an interface (empty vec = automatic/DHCP).
pub fn current_dns_servers(iface_index: u32) -> Result<Vec<String>, String> {
    let script = format!(
        "(Get-DnsClientServerAddress -InterfaceIndex {iface_index} -AddressFamily IPv4).ServerAddresses -join ','"
    );
    let s = run_ps(&script)?;
    let s = s.trim();
    if s.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect())
    }
}

/// Point the interface DNS at `server` (127.0.0.1).
pub fn set_dns(iface_index: u32, server: &str) -> Result<(), String> {
    // Validate before interpolating into a PowerShell script: a stray quote
    // in a server string would break (or inject into) the command.
    server
        .parse::<std::net::IpAddr>()
        .map_err(|_| format!("invalid DNS server address: {server:?}"))?;
    let script = format!(
        "Set-DnsClientServerAddress -InterfaceIndex {iface_index} -ServerAddresses '{server}'"
    );
    run_ps(&script)?;
    Ok(())
}

/// Restore DNS: previous servers if any, else reset to automatic.
pub fn restore_dns(iface_index: u32, servers: &[String]) -> Result<(), String> {
    if servers.is_empty() {
        run_ps(&format!(
            "Set-DnsClientServerAddress -InterfaceIndex {iface_index} -ResetServerAddresses"
        ))?;
    } else {
        for s in servers {
            s.parse::<std::net::IpAddr>()
                .map_err(|_| format!("invalid DNS server address: {s:?}"))?;
        }
        let list = servers
            .iter()
            .map(|s| format!("'{s}'"))
            .collect::<Vec<_>>()
            .join(",");
        run_ps(&format!(
            "Set-DnsClientServerAddress -InterfaceIndex {iface_index} -ServerAddresses {list}"
        ))?;
    }
    Ok(())
}
