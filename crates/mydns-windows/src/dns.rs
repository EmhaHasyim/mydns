//! PowerShell bridge for Windows DNS (§7 spec Step 2). No new deps —
//! `std::process::Command` + `powershell.exe`, same pattern as the spec says.
//!
//! All functions return Err with the PowerShell output attached; callers
//! must never claim success silently on failure.

use std::process::Command;

fn run_ps(script: &str) -> Result<String, String> {
    use std::process::Stdio;
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn powershell: {e}"))?;
    // A hung cmdlet must never freeze the app (observed with
    // Disable-NetAdapterChecksumOffload on a Wintun adapter).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(_) => break,
            None if std::time::Instant::now() > deadline => {
                let _ = child.kill();
                return Err(format!("powershell timed out after 30s: {script}"));
            }
            // ponytail: polling; a full pipe would delay detection - our
            // scripts emit short output only.
            None => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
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
    let s = run_powershell(script)?;
    s.trim()
        .parse::<u32>()
        .map_err(|_| format!("unexpected ifindex output: {s:?}"))
}

/// Next hop of the IPv4 default route (empty output = on-link).
pub fn default_route_gateway() -> Result<std::net::Ipv4Addr, String> {
    let script = "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop";
    let s = run_powershell(script)?;
    s.trim()
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| format!("unexpected gateway output: {s:?}"))
}

/// Run one PowerShell script, erroring with its output on failure.
pub fn run_powershell(script: &str) -> Result<String, String> {
    run_ps(script)
}

/// Current DNS servers on an interface for one family (`"IPv4"` or
/// `"IPv6"`; empty vec = automatic/DHCP for that family).
pub fn current_dns_servers(iface_index: u32, family: &str) -> Result<Vec<String>, String> {
    let script = format!(
        "(Get-DnsClientServerAddress -InterfaceIndex {iface_index} -AddressFamily {family}).ServerAddresses -join ','"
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

/// Point the interface DNS of one family at `server` (127.0.0.1 or ::1).
pub fn set_dns(iface_index: u32, family: &str, server: &str) -> Result<(), String> {
    // Validate before interpolating into a PowerShell script: a stray quote
    // in a server string would break (or inject into) the command.
    server
        .parse::<std::net::IpAddr>()
        .map_err(|_| format!("invalid DNS server address: {server:?}"))?;
    let script = format!(
        "Set-DnsClientServerAddress -InterfaceIndex {iface_index} -AddressFamily {family} -ServerAddresses '{server}'"
    );
    run_ps(&script)?;
    Ok(())
}

/// Restore DNS for one family: previous servers if any, else reset.
pub fn restore_dns(iface_index: u32, family: &str, servers: &[String]) -> Result<(), String> {
    if servers.is_empty() {
        run_ps(&format!(
            "Set-DnsClientServerAddress -InterfaceIndex {iface_index} -AddressFamily {family} -ResetServerAddresses"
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
            "Set-DnsClientServerAddress -InterfaceIndex {iface_index} -AddressFamily {family} -ServerAddresses {list}"
        ))?;
    }
    Ok(())
}
