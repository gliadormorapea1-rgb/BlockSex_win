import JSZip from 'jszip';
import type { HisnPolicy } from '../types/policy';
import { HISN_UI_HTML } from './windowsTemplates';

export type RustFileMap = Record<string, string>;

function toCrlf(text: string): string {
  return text.replace(/\r?\n/g, '\r\n');
}

function buildCargoToml(): string {
  return `[package]
name = "hisn-windows"
version = "2.1.0"
edition = "2021"
description = "Hisn Windows 10 — Ultra-fast Rust site/app blocker, anti-VPN, and anti-uninstall guard"

[[bin]]
name = "hisn-windows"
path = "src/main.rs"

[dependencies]
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
chrono = { version = "0.4", features = ["serde"] }
sysinfo = "=0.30.13"
sha2 = "0.10"
hmac = "0.12"
pbkdf2 = { version = "0.12", default-features = false, features = ["hmac"] }
hex = "0.4"
rand = "0.8"
subtle = "2.5"
tiny_http = "0.12"

[target.'cfg(windows)'.dependencies]
winreg = "0.52"

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
strip = true
`;
}

function buildConfigRs(): string {
  return `use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const INSTALL_DIR: &str = r"C:\\Program Files\\HisnWindows";
pub const DATA_DIR: &str = r"C:\\ProgramData\\HisnWindows";
pub const EXE_PATH: &str = r"C:\\Program Files\\HisnWindows\\hisn-windows.exe";
pub const WATCHDOG_EXE_PATH: &str = r"C:\\Program Files\\HisnWindows\\hisn-watchdog.exe";
pub const POLICY_PATH: &str = r"C:\\ProgramData\\HisnWindows\\policy.json";
pub const HOSTS_ORIG_PATH: &str = r"C:\\ProgramData\\HisnWindows\\hosts.orig";
pub const HOSTS_BACKUP_PATH: &str = r"C:\\ProgramData\\HisnWindows\\hosts.hisn";
pub const LOGS_PATH: &str = r"C:\\ProgramData\\HisnWindows\\logs.jsonl";
pub const USAGE_PATH: &str = r"C:\\ProgramData\\HisnWindows\\usage.json";
pub const STATE_PATH: &str = r"C:\\ProgramData\\HisnWindows\\daemon-state.json";
pub const HOSTS_PATH: &str = r"C:\\Windows\\System32\\drivers\\etc\\hosts";
pub const FW_GROUP: &str = "HisnWindowsGuard";

pub const DEFAULT_POLICY_JSON: &str = include_str!("../policy.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAuth {
    pub algorithm: String,
    pub iterations: u32,
    pub salt_hex: String,
    pub hash_hex: String,
    #[serde(default)]
    pub recovery_hash_hex: String,
    pub has_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteRule {
    pub id: String,
    pub domain: String,
    pub category: String,
    pub enabled: bool,
    pub mode: String,
    #[serde(default)]
    pub daily_limit_minutes: u32,
    #[serde(default)]
    pub used_today_minutes: u32,
    #[serde(default = "default_true")]
    pub include_subdomains: bool,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    pub id: String,
    pub name: String,
    pub process_name: String,
    #[serde(default)]
    pub exe_name: Option<String>,
    #[serde(default)]
    pub package_type: String,
    pub category: String,
    pub enabled: bool,
    pub mode: String,
    #[serde(default)]
    pub daily_limit_minutes: u32,
    #[serde(default)]
    pub used_today_minutes: u32,
    #[serde(default)]
    pub enforce_mask: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempException {
    pub id: String,
    pub target: String,
    pub target_type: String,
    pub duration_minutes: u32,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnConfig {
    pub block_open_vpn: bool,
    pub block_wire_guard: bool,
    pub block_ipsec: bool,
    pub block_pptp_l2tp: bool,
    pub block_warp: bool,
    pub block_tor: bool,
    pub block_shadowsocks: bool,
    pub block_quic: bool,
    pub block_doh_dot: bool,
    pub block_proxy_extensions: bool,
    pub block_browser_vpn_flags: bool,
    #[serde(default = "default_true")]
    pub apply_edge_policy: bool,
    pub kill_tunnel_interfaces: bool,
    #[serde(default = "default_true")]
    pub enforce_dns_sinkhole: bool,
    #[serde(default = "default_true")]
    pub enforce_windows_firewall: bool,
    pub enforce_safe_search: bool,
    pub family_dns_enabled: bool,
    #[serde(default)]
    pub extra_blocked_ports: Vec<u16>,
    #[serde(default)]
    pub blocked_interfaces: Vec<String>,
    #[serde(default)]
    pub blocked_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TamperConfig {
    pub immutable_configs: bool,
    #[serde(default = "default_true")]
    pub task_watchdog: bool,
    #[serde(default = "default_true")]
    pub uac_lock: bool,
    #[serde(default)]
    pub cooldown_minutes: u32,
    pub prevent_hosts_edit: bool,
    pub lock_during_focus: bool,
    pub desktop_notifications: bool,
    pub install_system_tray: bool,
    pub auto_escalate_enabled: bool,
    pub auto_escalate_threshold: u32,
    pub auto_escalate_minutes: u32,
    pub prevent_clock_tamper: bool,
    pub block_alt_browsers: bool,
    #[serde(default)]
    pub allowed_browsers: Vec<String>,
    pub block_portable_apps: bool,
    #[serde(default = "default_true")]
    pub block_ifeo_bypass: bool,
    pub custom_block_page_enabled: bool,
    #[serde(default)]
    pub block_page_message: String,
    #[serde(default = "default_true")]
    pub prevent_uninstall: bool,
    #[serde(default = "default_true")]
    pub service_dacl_lock: bool,
    #[serde(default = "default_true")]
    pub mutual_watchdog: bool,
    #[serde(default = "default_true")]
    pub hide_from_control_panel: bool,
    #[serde(default = "default_true")]
    pub block_task_mgr_tamper: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleSlot {
    pub id: String,
    pub name: String,
    pub mode: String,
    pub start_time: String,
    pub end_time: String,
    pub days: Vec<u32>,
    pub enabled: bool,
    pub strict_lock_during_slot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HisnPolicy {
    pub version: String,
    pub profile_name: String,
    pub updated_at: String,
    pub strict_mode_active: bool,
    pub admin_auth: AdminAuth,
    pub sites: Vec<SiteRule>,
    pub apps: Vec<AppRule>,
    pub allowlist_mode: bool,
    #[serde(default)]
    pub allowlist_domains: Vec<String>,
    #[serde(default)]
    pub temp_exceptions: Vec<TempException>,
    #[serde(default)]
    pub strict_lock_until: Option<i64>,
    #[serde(default)]
    pub hard_lock_until: Option<i64>,
    #[serde(default)]
    pub hard_lock_reason: String,
    pub sleep_lock_enabled: bool,
    pub sleep_lock_start: String,
    pub sleep_lock_end: String,
    pub earn_time_enabled: bool,
    pub earn_time_focus_minutes: u32,
    pub earn_time_reward_minutes: u32,
    pub earned_reward_minutes: u32,
    pub vpn: VpnConfig,
    pub tamper: TamperConfig,
    #[serde(default)]
    pub schedules: Vec<ScheduleSlot>,
    pub pomodoro_focus_minutes: u32,
    pub pomodoro_break_minutes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub id: String,
    pub timestamp: String,
    #[serde(rename = "type")]
    pub ev_type: String,
    pub target: String,
    pub detail: String,
    pub layer: String,
    pub severity: String,
}

fn default_true() -> bool {
    true
}

pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

pub fn load_policy() -> Option<HisnPolicy> {
    let raw = fs::read_to_string(POLICY_PATH).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_policy(policy: &mut HisnPolicy) -> Result<(), String> {
    fs::create_dir_all(DATA_DIR).map_err(|e| e.to_string())?;
    policy.updated_at = Utc::now().to_rfc3339();
    let json = serde_json::to_string_pretty(policy).map_err(|e| e.to_string())?;
    let tmp = PathBuf::from(format!("{POLICY_PATH}.tmp"));
    fs::write(&tmp, json.as_bytes()).map_err(|e| e.to_string())?;
    fs::rename(&tmp, POLICY_PATH).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn write_log(ev_type: &str, target: &str, detail: &str, layer: &str, severity: &str) {
    let _ = fs::create_dir_all(DATA_DIR);
    let ev = LogEvent {
        id: format!("log-{}-{}", now_ms(), rand::random::<u16>()),
        timestamp: Utc::now().to_rfc3339(),
        ev_type: ev_type.to_string(),
        target: target.to_string(),
        detail: detail.to_string(),
        layer: layer.to_string(),
        severity: severity.to_string(),
    };
    if let Ok(line) = serde_json::to_string(&ev) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(LOGS_PATH) {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn read_logs(limit: usize) -> Vec<LogEvent> {
    if !Path::new(LOGS_PATH).exists() {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(LOGS_PATH) else {
        return Vec::new();
    };
    let mut items: Vec<LogEvent> = raw
        .lines()
        .filter_map(|ln| serde_json::from_str::<LogEvent>(ln).ok())
        .collect();
    items.reverse();
    items.truncate(limit);
    items
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_lowercase();
    s = s.trim_start_matches("https://").trim_start_matches("http://").to_string();
    if let Some(stripped) = s.strip_prefix("www.") {
        s = stripped.to_string();
    }
    if let Some(idx) = s.find(['/', '?', '#']) {
        s.truncate(idx);
    }
    if let Some(idx) = s.find(':') {
        s.truncate(idx);
    }
    if s.is_empty() || s == "localhost" || !s.contains('.') {
        return None;
    }
    if !s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-') {
        return None;
    }
    Some(s)
}

#[cfg(windows)]
pub fn run_hidden(program: &str, args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn run_hidden(program: &str, args: &[&str]) -> bool {
    std::process::Command::new(program)
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(windows)]
pub fn run_hidden_output(program: &str, args: &[&str]) -> String {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

#[cfg(not(windows))]
pub fn run_hidden_output(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        return run_hidden("net", &["session"]);
    }
    #[cfg(not(windows))]
    {
        false
    }
}
`;
}

function buildCryptoRs(): string {
  return `use crate::config::{now_ms, AdminAuth, HisnPolicy};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub fn pbkdf2_sha256_hex(secret: &str, salt_hex: &str, iterations: u32) -> Option<String> {
    let salt = hex::decode(salt_hex.trim()).ok()?;
    let mut derived = [0u8; 32];
    pbkdf2_hmac::<Sha256>(secret.as_bytes(), &salt, iterations, &mut derived);
    Some(hex::encode(derived))
}

pub fn create_admin_auth(password: &str, recovery_key: Option<&str>) -> AdminAuth {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let iterations = 120_000;
    let hash_hex = pbkdf2_sha256_hex(password, &salt_hex, iterations).unwrap_or_default();
    let recovery_hash_hex = recovery_key
        .map(str::trim)
        .filter(|k| k.len() >= 8)
        .and_then(|k| pbkdf2_sha256_hex(k, &salt_hex, iterations))
        .unwrap_or_default();
    AdminAuth {
        algorithm: "PBKDF2-HMAC-SHA256".to_string(),
        iterations,
        salt_hex,
        hash_hex,
        recovery_hash_hex,
        has_password: true,
    }
}

pub fn timing_safe_eq_hex(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn is_hard_lock_active(policy: &HisnPolicy) -> bool {
    policy.hard_lock_until.map(|u| u > now_ms()).unwrap_or(false)
}

pub fn verify_admin_secret(policy: &HisnPolicy, secret: &str, require_recovery: bool) -> bool {
    let auth = &policy.admin_auth;
    if !auth.has_password || auth.hash_hex.is_empty() {
        return true;
    }
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return false;
    }
    let iters = if auth.iterations == 0 { 120_000 } else { auth.iterations };
    let Some(derived) = pbkdf2_sha256_hex(trimmed, &auth.salt_hex, iters) else {
        return false;
    };
    if !require_recovery && timing_safe_eq_hex(&derived, &auth.hash_hex) {
        return true;
    }
    if !auth.recovery_hash_hex.is_empty() && timing_safe_eq_hex(&derived, &auth.recovery_hash_hex) {
        return true;
    }
    false
}
`;
}

function buildHostsRs(): string {
  return `use crate::anti_uninstall::set_file_lock;
use crate::config::{
    normalize_domain, run_hidden, write_log, HisnPolicy, DATA_DIR, HOSTS_BACKUP_PATH,
    HOSTS_ORIG_PATH, HOSTS_PATH,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub fn sha256_file(path: &str) -> Option<String> {
    let data = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Some(hex::encode(hasher.finalize()))
}

pub fn apply_hosts_and_dns(policy: &HisnPolicy) -> Result<(), String> {
    fs::create_dir_all(DATA_DIR).map_err(|e| e.to_string())?;
    set_file_lock(false);

    let mut base_lines: Vec<String> = Vec::new();
    if Path::new(HOSTS_ORIG_PATH).exists() {
        if let Ok(raw) = fs::read_to_string(HOSTS_ORIG_PATH) {
            base_lines = raw.lines().map(|l| l.to_string()).collect();
        }
    } else if Path::new(HOSTS_PATH).exists() {
        if let Ok(raw) = fs::read_to_string(HOSTS_PATH) {
            let mut in_block = false;
            for line in raw.lines() {
                if line.contains("BEGIN HISN WINDOWS BLOCKLIST") {
                    in_block = true;
                    continue;
                }
                if line.contains("END HISN WINDOWS BLOCKLIST") {
                    in_block = false;
                    continue;
                }
                if !in_block {
                    base_lines.push(line.to_string());
                }
            }
            let _ = fs::write(HOSTS_ORIG_PATH, base_lines.join("\\r\\n"));
        }
    }

    let mut domains = BTreeSet::new();
    for site in &policy.sites {
        if site.enabled {
            if let Some(d) = normalize_domain(&site.domain) {
                domains.insert(d);
            }
        }
    }

    let mut out = base_lines;
    out.push(String::new());
    out.push("# --- BEGIN HISN WINDOWS BLOCKLIST ---".to_string());
    if policy.vpn.enforce_dns_sinkhole {
        for d in &domains {
            out.push(format!("0.0.0.0 {d}"));
            out.push(format!("0.0.0.0 www.{d}"));
            out.push(format!(":: {d}"));
        }
    }
    if policy.vpn.block_doh_dot {
        out.push("# DoH Canary Domains".to_string());
        out.push("0.0.0.0 use-application-dns.net".to_string());
        out.push("0.0.0.0 mask.icloud.com".to_string());
        out.push("0.0.0.0 mask-h2.icloud.com".to_string());
    }
    if policy.vpn.enforce_safe_search {
        out.push("# SafeSearch VIPs".to_string());
        out.push("216.239.38.120 www.google.com".to_string());
        out.push("216.239.38.120 google.com".to_string());
        out.push("204.79.197.220 www.bing.com".to_string());
        if !domains.contains("youtube.com") {
            out.push("216.239.38.120 www.youtube.com".to_string());
            out.push("216.239.38.120 m.youtube.com".to_string());
        }
    }
    out.push("# --- END HISN WINDOWS BLOCKLIST ---".to_string());
    out.push(String::new());

    let content = out.join("\\r\\n");
    fs::write(HOSTS_PATH, content.as_bytes()).map_err(|e| e.to_string())?;
    fs::write(HOSTS_BACKUP_PATH, content.as_bytes()).map_err(|e| e.to_string())?;

    let _ = run_hidden("ipconfig", &["/flushdns"]);

    if policy.vpn.family_dns_enabled {
        let _ = run_hidden(
            "powershell.exe",
            &[
                "-NoProfile",
                "-Command",
                "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface -eq $true } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @('1.1.1.3','1.0.0.3','9.9.9.11') -ErrorAction SilentlyContinue }",
            ],
        );
    }

    if policy.tamper.immutable_configs {
        set_file_lock(true);
    }
    Ok(())
}

pub fn guard_hosts_integrity(policy: &HisnPolicy) {
    if !policy.tamper.prevent_hosts_edit {
        return;
    }
    let Some(h_cur) = sha256_file(HOSTS_PATH) else { return };
    let Some(h_bak) = sha256_file(HOSTS_BACKUP_PATH) else { return };
    if h_cur != h_bak {
        set_file_lock(false);
        let _ = fs::copy(HOSTS_BACKUP_PATH, HOSTS_PATH);
        let _ = run_hidden("ipconfig", &["/flushdns"]);
        if policy.tamper.immutable_configs {
            set_file_lock(true);
        }
        write_log(
            "tamper_attempt",
            "hosts",
            "تم رصد تعديل غير مصرح به في ملف hosts واستعادته فورًا (SHA-256).",
            "Rust Integrity Guard",
            "critical",
        );
    }
}
`;
}

function buildFirewallRs(): string {
  return `use crate::config::{run_hidden, run_hidden_output, HisnPolicy, FW_GROUP};
use std::collections::BTreeSet;

fn add_port_rule(name: &str, proto: &str, ports: &str) {
    let _ = run_hidden(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={name}"),
            "dir=out",
            "action=block",
            &format!("protocol={proto}"),
            &format!("remoteport={ports}"),
            "profile=any",
            &format!("group={FW_GROUP}"),
        ],
    );
}

pub fn remove_firewall_rules() {
    let _ = run_hidden(
        "netsh",
        &["advfirewall", "firewall", "delete", "rule", &format!("group={FW_GROUP}")],
    );
}

pub fn apply_firewall_rules(policy: &HisnPolicy) {
    remove_firewall_rules();
    if !policy.vpn.enforce_windows_firewall {
        return;
    }
    let v = &policy.vpn;
    if v.block_open_vpn {
        add_port_rule("Hisn Block OpenVPN UDP", "UDP", "1194");
        add_port_rule("Hisn Block OpenVPN TCP", "TCP", "1194");
    }
    if v.block_wire_guard {
        add_port_rule("Hisn Block WireGuard", "UDP", "51820");
    }
    if v.block_ipsec {
        add_port_rule("Hisn Block IPsec IKEv2", "UDP", "500,4500");
    }
    if v.block_pptp_l2tp {
        add_port_rule("Hisn Block PPTP", "TCP", "1723");
        add_port_rule("Hisn Block L2TP", "UDP", "1701");
    }
    if v.block_warp {
        add_port_rule("Hisn Block Cloudflare WARP", "UDP", "2408");
    }
    if v.block_tor {
        add_port_rule("Hisn Block Tor Network", "TCP", "9001,9030,9050,9150");
    }
    if v.block_shadowsocks {
        add_port_rule("Hisn Block Shadowsocks SOCKS5", "TCP", "1080,8388,8443");
    }
    if v.block_quic {
        add_port_rule("Hisn Block QUIC HTTP3", "UDP", "443");
    }
    if v.block_doh_dot {
        add_port_rule("Hisn Block DoT TCP", "TCP", "853");
        add_port_rule("Hisn Block DoT UDP", "UDP", "853");
        let _ = run_hidden(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Hisn Block Public DoH Resolvers",
                "dir=out",
                "action=block",
                "protocol=TCP",
                "remoteport=443",
                "remoteip=1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,208.67.222.222,208.67.220.220,2606:4700:4700::1111,2606:4700:4700::1001,2001:4860:4860::8888,2001:4860:4860::8844,2620:fe::fe",
                "profile=any",
                &format!("group={FW_GROUP}"),
            ],
        );
    }

    let blocked: BTreeSet<String> = v.blocked_ips.iter().filter_map(|raw| {
        let ip = raw.trim(); let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok()) { Some(ip.to_string()) } else { None }
    }).collect();
    if !blocked.is_empty() {
        let joined = blocked.into_iter().collect::<Vec<_>>().join(",");
        let _ = run_hidden("netsh", &["advfirewall", "firewall", "add", "rule", "name=Hisn Block Custom IPs", "dir=out", "action=block", &format!("remoteip={joined}"), "profile=any", &format!("group={FW_GROUP}")]);
    }

    let extra: BTreeSet<String> = v
        .extra_blocked_ports
        .iter()
        .filter(|&&p| p >= 1)
        .map(|p| p.to_string())
        .collect();
    if !extra.is_empty() {
        let joined = extra.into_iter().collect::<Vec<_>>().join(",");
        add_port_rule("Hisn Block Extra Proxy Ports", "TCP", &joined);
    }
}

pub fn count_firewall_rules() -> usize {
    let out = run_hidden_output(
        "netsh",
        &["advfirewall", "firewall", "show", "rule", &format!("name=all")],
    );
    out.lines().filter(|l| l.contains("Hisn Block ")).count()
}
`;
}

function buildBrowserRs(): string {
  return `use crate::config::{normalize_domain, HisnPolicy};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const CHROME_EXT_IDS: &[&str] = &[
    "jplgfhpmjnbigmhklmmbgecoobifkmpa",
    "fjoaledfpmneenckfbpdfhkmimnjocfa",
    "omghfjlpggmjjaagoclmmobgdodcjboh",
    "gjknjjomckknofjidppipffbpoekiipm",
    "majdfhpaihoncoakbjgbdhglocklcgno",
    "oofgbpoabipfcfjapgnbbjjaenockbdp",
    "hnmpcagpplmpfojmgmnngilcnanddlhb",
];

const FIREFOX_EXT_IDS: &[&str] = &[
    "vpn@proton.ch",
    "nordvpnproxy@nordvpn.com",
    "browsec@browsec.com",
    "support@windscribe.com",
    "{d19a89b9-76c1-4a61-bcd4-49e8de916403}",
];

#[cfg(windows)]
pub fn apply_browser_and_ifeo(policy: &HisnPolicy) {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut domains = BTreeSet::new();
    for s in &policy.sites {
        if s.enabled {
            if let Some(d) = normalize_domain(&s.domain) {
                domains.insert(d);
            }
        }
    }
    let allow_domains: BTreeSet<String> = policy
        .allowlist_domains
        .iter()
        .filter_map(|d| normalize_domain(d))
        .collect();

    let (block_list, allow_list): (Vec<String>, Vec<String>) = if policy.allowlist_mode {
        let mut al = Vec::new();
        for d in &allow_domains {
            al.push(format!("*://{d}/*"));
            al.push(format!("*://*.{d}/*"));
        }
        al.push("http://127.0.0.1:47820/*".to_string());
        al.push("http://localhost:47820/*".to_string());
        (vec!["*".to_string()], al)
    } else {
        let mut bl = Vec::new();
        for d in &domains {
            bl.push(format!("*://{d}/*"));
            bl.push(format!("*://*.{d}/*"));
        }
        (bl, Vec::new())
    };

    let mut reg_roots = vec![
        r"SOFTWARE\\Policies\\Google\\Chrome",
        r"SOFTWARE\\Policies\\Chromium",
        r"SOFTWARE\\Policies\\BraveSoftware\\Brave",
    ];
    if policy.vpn.apply_edge_policy {
        reg_roots.push(r"SOFTWARE\\Policies\\Microsoft\\Edge");
    }

    for root in reg_roots {
        if let Ok((key, _)) = hklm.create_subkey(root) {
            let _ = key.set_value(
                "DnsOverHttpsMode",
                &if policy.vpn.block_doh_dot { "off" } else { "automatic" },
            );
            let _ = key.set_value(
                "ProxyMode",
                &if policy.vpn.block_browser_vpn_flags { "direct" } else { "system" },
            );
            let flag: u32 = if policy.vpn.block_browser_vpn_flags { 1 } else { 0 };
            let guest: u32 = if policy.vpn.block_browser_vpn_flags { 0 } else { 1 };
            let devtools: u32 = if policy.tamper.immutable_configs { 2 } else { 1 };
            let _ = key.set_value("IncognitoModeAvailability", &flag);
            let _ = key.set_value("InPrivateModeAvailability", &flag);
            let _ = key.set_value("BrowserGuestModeEnabled", &guest);
            let _ = key.set_value("DeveloperToolsAvailability", &devtools);

            if policy.vpn.enforce_safe_search {
                let _ = key.set_value("ForceGoogleSafeSearch", &1u32);
                let _ = key.set_value("ForceYouTubeRestrict", &2u32);
            } else {
                let _ = key.delete_value("ForceGoogleSafeSearch");
                let _ = key.delete_value("ForceYouTubeRestrict");
            }

            let _ = key.delete_subkey_all("URLBlocklist");
            if let Ok((bl_key, _)) = key.create_subkey("URLBlocklist") {
                for (idx, pat) in block_list.iter().enumerate() {
                    let _ = bl_key.set_value((idx + 1).to_string(), pat);
                }
            }

            let _ = key.delete_subkey_all("URLAllowlist");
            if !allow_list.is_empty() {
                if let Ok((al_key, _)) = key.create_subkey("URLAllowlist") {
                    for (idx, pat) in allow_list.iter().enumerate() {
                        let _ = al_key.set_value((idx + 1).to_string(), pat);
                    }
                }
            }

            let _ = key.delete_subkey_all("ExtensionInstallBlocklist");
            if policy.vpn.block_proxy_extensions {
                if let Ok((ext_key, _)) = key.create_subkey("ExtensionInstallBlocklist") {
                    for (idx, id) in CHROME_EXT_IDS.iter().enumerate() {
                        let _ = ext_key.set_value((idx + 1).to_string(), id);
                    }
                }
            }
        }
    }

    // Firefox enterprise policies.json
    let mut ff_ext = serde_json::Map::new();
    if policy.vpn.block_proxy_extensions {
        for id in FIREFOX_EXT_IDS {
            ff_ext.insert(id.to_string(), json!({ "installation_mode": "blocked" }));
        }
    }
    let ff_filter = if policy.allowlist_mode {
        json!({ "Block": ["<all_urls>"], "Exceptions": allow_list })
    } else {
        json!({ "Block": block_list })
    };
    let mut ff_policies = json!({
        "DNSOverHTTPS": { "Enabled": !policy.vpn.block_doh_dot, "Locked": policy.vpn.block_doh_dot },
        "DisablePrivateBrowsing": policy.vpn.block_browser_vpn_flags,
        "DisableDeveloperTools": policy.tamper.immutable_configs,
        "Proxy": { "Mode": if policy.vpn.block_browser_vpn_flags { "none" } else { "system" }, "Locked": policy.vpn.block_browser_vpn_flags },
        "WebsiteFilter": ff_filter,
        "ExtensionSettings": ff_ext
    });
    if policy.vpn.block_doh_dot {
        ff_policies["Preferences"] = json!({
            "network.trr.mode": { "Value": 5, "Status": "locked" }
        });
    }
    let ff_json = serde_json::to_string_pretty(&json!({ "policies": ff_policies })).unwrap_or_default();
    for dir in [
        r"C:\\Program Files\\Mozilla Firefox\\distribution",
        r"C:\\Program Files (x86)\\Mozilla Firefox\\distribution",
    ] {
        if let Some(parent) = Path::new(dir).parent() {
            if parent.exists() {
                let _ = fs::create_dir_all(dir);
                let _ = fs::write(format!(r"{dir}\\policies.json"), ff_json.as_bytes());
            }
        }
    }

    // IFEO Registry hard blocks for always-blocked apps
    for app in &policy.apps {
        let exe = app
            .exe_name
            .clone()
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| format!("{}.exe", app.process_name.trim()));
        if !exe.to_lowercase().ends_with(".exe") {
            continue;
        }
        let path = format!(
            r"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe}"
        );
        if app.enabled && app.enforce_mask && app.mode == "always" && policy.tamper.block_ifeo_bypass {
            if let Ok((key, _)) = hklm.create_subkey(&path) {
                let _ = key.set_value("Debugger", &"cmd.exe /c exit 1");
            }
        } else if let Ok(key) = hklm.open_subkey_with_flags(&path, winreg::enums::KEY_ALL_ACCESS) {
            if let Ok(val) = key.get_value::<String, _>("Debugger") {
                if val == "cmd.exe /c exit 1" {
                    let _ = key.delete_value("Debugger");
                }
            }
        }
    }
}

#[cfg(windows)]
pub fn remove_browser_and_ifeo(policy: Option<&HisnPolicy>) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS};
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for root in [
        r"SOFTWARE\\Policies\\Google\\Chrome",
        r"SOFTWARE\\Policies\\Chromium",
        r"SOFTWARE\\Policies\\BraveSoftware\\Brave",
        r"SOFTWARE\\Policies\\Microsoft\\Edge",
    ] {
        if let Ok(key) = hklm.open_subkey_with_flags(root, KEY_ALL_ACCESS) {
            for sub in ["URLBlocklist", "URLAllowlist", "ExtensionInstallBlocklist"] {
                let _ = key.delete_subkey_all(sub);
            }
            for prop in [
                "DnsOverHttpsMode",
                "ProxyMode",
                "IncognitoModeAvailability",
                "InPrivateModeAvailability",
                "BrowserGuestModeEnabled",
                "DeveloperToolsAvailability",
                "ForceGoogleSafeSearch",
                "ForceYouTubeRestrict",
            ] {
                let _ = key.delete_value(prop);
            }
        }
    }
    for ff in [
        r"C:\\Program Files\\Mozilla Firefox\\distribution\\policies.json",
        r"C:\\Program Files (x86)\\Mozilla Firefox\\distribution\\policies.json",
    ] {
        let _ = fs::remove_file(ff);
    }
    if let Some(p) = policy {
        for app in &p.apps {
            let exe = app
                .exe_name
                .clone()
                .filter(|e| !e.trim().is_empty())
                .unwrap_or_else(|| format!("{}.exe", app.process_name.trim()));
            let path = format!(
                r"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{exe}"
            );
            if let Ok(key) = hklm.open_subkey_with_flags(&path, KEY_ALL_ACCESS) {
                if let Ok(val) = key.get_value::<String, _>("Debugger") {
                    if val == "cmd.exe /c exit 1" {
                        let _ = key.delete_value("Debugger");
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub fn apply_browser_and_ifeo(_policy: &HisnPolicy) {}
#[cfg(not(windows))]
pub fn remove_browser_and_ifeo(_policy: Option<&HisnPolicy>) {}
`;
}

function buildAntiUninstallRs(): string {
  return `use crate::config::{
    run_hidden, HisnPolicy, DATA_DIR, EXE_PATH, HOSTS_BACKUP_PATH, HOSTS_PATH, INSTALL_DIR,
    POLICY_PATH, WATCHDOG_EXE_PATH,
};
use std::path::Path;

pub fn set_file_lock(enable: bool) {
    let targets = [
        HOSTS_PATH,
        POLICY_PATH,
        HOSTS_BACKUP_PATH,
        EXE_PATH,
        WATCHDOG_EXE_PATH,
        INSTALL_DIR,
        DATA_DIR,
    ];
    for t in targets {
        if !Path::new(t).exists() {
            continue;
        }
        if enable {
            let _ = run_hidden("attrib", &["+R", t]);
            // Grant SYSTEM full control and Admins/Users Read+Execute, then deny Write/Delete
            let _ = run_hidden(
                "icacls",
                &[
                    t,
                    "/grant",
                    "*S-1-5-18:(F)",
                    "/grant",
                    "*S-1-5-32-544:(RX)",
                    "/grant",
                    "*S-1-5-32-545:(RX)",
                    "/deny",
                    "*S-1-5-32-545:(W,D,WD,AD)",
                    "/deny",
                    "*S-1-5-32-544:(DE,WD,AD)",
                    "/Q",
                ],
            );
        } else {
            let _ = run_hidden(
                "icacls",
                &[
                    t,
                    "/remove:d",
                    "*S-1-5-32-545",
                    "/remove:d",
                    "*S-1-5-32-544",
                    "/Q",
                ],
            );
            let _ = run_hidden("attrib", &["-R", "-S", "-H", t]);
        }
    }
}

#[cfg(windows)]
pub fn apply_uninstall_registry_lock(policy: &HisnPolicy) {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key_path = r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\HisnWindows";
    if let Ok((key, _)) = hklm.create_subkey(key_path) {
        let _ = key.set_value("DisplayName", &"حصن ويندوز (Hisn Windows)");
        let _ = key.set_value("DisplayVersion", &policy.version);
        let _ = key.set_value("Publisher", &"Hisn Windows Local Guard");
        let _ = key.set_value("InstallLocation", &INSTALL_DIR);
        if policy.tamper.prevent_uninstall || policy.tamper.hide_from_control_panel {
            // Prevent Remove / Modify / Repair in Windows Apps & Features & Control Panel
            let _ = key.set_value("NoRemove", &1u32);
            let _ = key.set_value("NoModify", &1u32);
            let _ = key.set_value("NoRepair", &1u32);
            let _ = key.set_value("SystemComponent", &1u32);
            let _ = key.delete_value("UninstallString");
        } else {
            let _ = key.set_value("NoRemove", &0u32);
            let _ = key.set_value("SystemComponent", &0u32);
            let _ = key.set_value("UninstallString", &format!(r#""{}" --uninstall"#, EXE_PATH));
        }
    }
}

#[cfg(not(windows))]
pub fn apply_uninstall_registry_lock(_policy: &HisnPolicy) {}

pub fn apply_service_dacl_and_recovery(policy: &HisnPolicy) {
    // Configure Scheduled Tasks restart & highest SYSTEM privilege
    let _ = run_hidden(
        "sc.exe",
        &[
            "failure",
            "HisnWindowsSvc",
            "reset=",
            "0",
            "actions=",
            "restart/1000/restart/1000/restart/1000",
        ],
    );

    if policy.tamper.service_dacl_lock && policy.tamper.prevent_uninstall {
        // Harden Windows Service DACL: deny STOP (WP), PAUSE/CONTINUE (RP), DELETE (SD) to Users & interactive Admins
        // SYSTEM (SY) keeps full control (GA).
        let _ = run_hidden(
            "sc.exe",
            &[
                "sdset",
                "HisnWindowsSvc",
                "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)",
            ],
        );
    }
}

pub fn register_tasks_and_autostart(policy: &HisnPolicy) {
    let daemon_cmd = format!(r#""{}" --daemon"#, EXE_PATH);
    let ui_cmd = format!(r#""{}" --ui-server"#, EXE_PATH);
    let wd_cmd = format!(r#""{}" --watchdog"#, WATCHDOG_EXE_PATH);

    // Register startup SYSTEM tasks via schtasks (works cleanly on all Windows 10 editions)
    let _ = run_hidden(
        "schtasks",
        &[
            "/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST",
            "/SC", "ONSTART", "/TN", "HisnWindowsDaemon", "/TR", &daemon_cmd,
        ],
    );
    let _ = run_hidden(
        "schtasks",
        &[
            "/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST",
            "/SC", "ONSTART", "/TN", "HisnWindowsUiServer", "/TR", &ui_cmd,
        ],
    );

    if policy.tamper.task_watchdog || policy.tamper.mutual_watchdog {
        let _ = run_hidden(
            "schtasks",
            &[
                "/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST",
                "/SC", "MINUTE", "/MO", "1", "/TN", "HisnWindowsWatchdog", "/TR", &wd_cmd,
            ],
        );
    }

    // Start immediately
    let _ = run_hidden("schtasks", &["/Run", "/TN", "HisnWindowsDaemon"]);
    let _ = run_hidden("schtasks", &["/Run", "/TN", "HisnWindowsUiServer"]);
    if policy.tamper.task_watchdog || policy.tamper.mutual_watchdog {
        let _ = run_hidden("schtasks", &["/Run", "/TN", "HisnWindowsWatchdog"]);
    }
}

pub fn remove_anti_uninstall_artifacts() {
    set_file_lock(false);
    // Restore default permissive DACL if service exists
    let _ = run_hidden(
        "sc.exe",
        &[
            "sdset",
            "HisnWindowsSvc",
            "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWLOCRRC;;;IU)",
        ],
    );
    for tn in ["HisnWindowsWatchdog", "HisnWindowsDaemon", "HisnWindowsUiServer"] {
        let _ = run_hidden("schtasks", &["/End", "/TN", tn]);
        let _ = run_hidden("schtasks", &["/Delete", "/TN", tn, "/F"]);
    }
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let _ = hklm.delete_subkey_all(
            r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\HisnWindows",
        );
    }
}

pub fn is_tamper_cmdline(cmdline: &str) -> bool {
    let low = cmdline.to_lowercase();
    let targets_hisn = low.contains("hisnwindows")
        || low.contains("hisn-windows")
        || low.contains("hisn-watchdog")
        || low.contains("hisnwindowssvc")
        || low.contains("hisnwindowsdaemon")
        || low.contains("hisnwindowswatchdog");
    if !targets_hisn {
        return false;
    }
    low.contains("taskkill")
        || low.contains("stop-process")
        || low.contains("sc delete")
        || low.contains("sc stop")
        || low.contains("schtasks /delete")
        || low.contains("schtasks /end")
        || low.contains("remove-item")
        || low.contains("icacls")
        || low.contains("reg delete")
}
`;
}

function buildDaemonRs(): string {
  return `use crate::anti_uninstall::is_tamper_cmdline;
use crate::config::{
    load_policy, now_ms, read_logs, run_hidden, save_policy, write_log, HisnPolicy,
    STATE_PATH, USAGE_PATH,
};
use crate::crypto::is_hard_lock_active;
use crate::firewall::{apply_firewall_rules, count_firewall_rules};
use crate::hosts::guard_hosts_integrity;
use chrono::{Datelike, Local, Timelike, Utc};
use std::collections::HashMap;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::System;

fn parse_hhmm(s: &str) -> Option<u32> {
    let mut parts = s.split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    Some(h * 60 + m)
}

fn is_window_active(start_str: &str, end_str: &str) -> bool {
    let now = Local::now();
    let cur = now.hour() * 60 + now.minute();
    let (Some(start), Some(end)) = (parse_hhmm(start_str), parse_hhmm(end_str)) else {
        return false;
    };
    if start <= end {
        cur >= start && cur <= end
    } else {
        cur >= start || cur <= end
    }
}

fn is_schedule_active(policy: &HisnPolicy) -> bool {
    let day_idx = Local::now().weekday().num_days_from_sunday(); // Sun=0..Sat=6
    policy.schedules.iter().any(|slot| {
        slot.enabled
            && slot.mode != "break"
            && slot.days.contains(&day_idx)
            && is_window_active(&slot.start_time, &slot.end_time)
    })
}

fn is_temp_exception_active(policy: &HisnPolicy, target_type: &str, target: &str) -> bool {
    let now = now_ms();
    let t_clean = target.trim().to_lowercase();
    let t_base = t_clean.strip_suffix(".exe").unwrap_or(&t_clean);
    policy.temp_exceptions.iter().any(|ex| {
        if ex.target_type != target_type || ex.expires_at <= now {
            return false;
        }
        let ex_clean = ex.target.trim().to_lowercase();
        let ex_base = ex_clean.strip_suffix(".exe").unwrap_or(&ex_clean);
        !ex_base.is_empty() && (ex_base == t_base || t_clean.ends_with(&format!(".{ex_base}")))
    })
}

fn load_usage() -> HashMap<String, u64> {
    fs::read_to_string(USAGE_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_usage(map: &HashMap<String, u64>) {
    if let Ok(json) = serde_json::to_string(map) {
        let _ = fs::write(USAGE_PATH, json);
    }
}

fn enforce_processes(sys: &mut System, policy: &HisnPolicy, sched_active: bool) {
    sys.refresh_processes();
    let self_pid = std::process::id();
    let now = now_ms();
    let escalated = policy.strict_lock_until.map(|u| u > now).unwrap_or(false);
    let hard = is_hard_lock_active(policy);
    let sleep = policy.sleep_lock_enabled
        && is_window_active(&policy.sleep_lock_start, &policy.sleep_lock_end);

    let today = Local::now().format("%Y-%m-%d").to_string();
    let mut usage = load_usage();
    let mut usage_changed = false;

    let allowed_browsers: Vec<String> = if policy.tamper.allowed_browsers.is_empty() {
        vec!["firefox".into(), "chrome".into(), "brave".into(), "msedge".into()]
    } else {
        policy.tamper.allowed_browsers.iter().map(|b| b.trim().to_lowercase()).collect()
    };
    let all_alt = [
        "tor", "opera", "opera_gx", "vivaldi", "librewolf", "waterfox", "zen", "browser",
        "yandex", "maxthon", "midori", "chromium",
    ];

    for (pid, proc_info) in sys.processes() {
        if pid.as_u32() == self_pid {
            continue;
        }
        let pname_raw = proc_info.name().to_lowercase();
        let pbase = pname_raw.strip_suffix(".exe").unwrap_or(&pname_raw);

        // 1. Anti-tamper command blocking (protects against sc delete / taskkill / schtasks /delete)
        if policy.tamper.prevent_uninstall && policy.tamper.block_task_mgr_tamper {
            if matches!(pbase, "taskkill" | "sc" | "schtasks" | "reg" | "icacls" | "cmd" | "powershell" | "pwsh") {
                let cmd_joined = proc_info.cmd().join(" ");
                if is_tamper_cmdline(&cmd_joined) {
                    proc_info.kill();
                    write_log(
                        "tamper_attempt",
                        &format!("{pbase} (PID {})", pid.as_u32()),
                        "تم إيقاف أمر يحاول تعطيل أو إلغاء تثبيت حصن ويندوز.",
                        "Anti-Uninstall Guard",
                        "critical",
                    );
                    continue;
                }
            }
        }

        // 2. Blocked applications (always / schedule / budget)
        for app in policy.apps.iter().filter(|a| a.enabled) {
            let target_proc = app.process_name.trim().to_lowercase();
            let target_base = target_proc.strip_suffix(".exe").unwrap_or(&target_proc);
            let target_exe_base = app
                .exe_name
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_lowercase();
            let target_exe_clean = target_exe_base.strip_suffix(".exe").unwrap_or(&target_exe_base);

            if pbase != target_base && (target_exe_clean.is_empty() || pbase != target_exe_clean) {
                continue;
            }
            if is_temp_exception_active(policy, "app", target_base) {
                break;
            }

            let mut should_kill = false;
            let mut reason = String::new();
            match app.mode.as_str() {
                "always" => {
                    should_kill = true;
                    reason = "حظر دائم صارم للتطبيق".to_string();
                }
                "schedule" if sched_active || escalated || hard || sleep || policy.strict_mode_active => {
                    should_kill = true;
                    reason = "محظور أثناء جدول التركيز / القفل الصارم".to_string();
                }
                "budget" => {
                    let key = format!("{today}|{}", app.id);
                    let used = usage.entry(key).or_insert(0);
                    *used += 1;
                    usage_changed = true;
                    if *used >= (app.daily_limit_minutes as u64) * 60 {
                        should_kill = true;
                        reason = format!("تجاوز الحد اليومي ({} دقيقة)", app.daily_limit_minutes);
                    }
                }
                _ => {}
            }
            if should_kill {
                proc_info.kill();
                write_log(
                    "app_blocked",
                    &format!("{} (PID {})", app.name, pid.as_u32()),
                    &reason,
                    "Rust Process Guard",
                    "warn",
                );
            }
            break;
        }

        // 3. Alt-browser blocking
        if policy.tamper.block_alt_browsers
            && all_alt.contains(&pbase)
            && !allowed_browsers.iter().any(|b| b == pbase)
        {
            proc_info.kill();
            write_log(
                "app_blocked",
                &format!("{pbase}.exe (PID {})", pid.as_u32()),
                "حظر متصفح بديل غير مصرّح به.",
                "Alt-Browser Guard",
                "warn",
            );
            continue;
        }

        // 4. Portable VPN/proxy exes from Temp directories
        if policy.tamper.block_portable_apps {
            if let Some(exe_path) = proc_info.exe() {
                let lp = exe_path.to_string_lossy().to_lowercase();
                if !lp.contains("hisnwindows")
                    && (lp.contains(r"\\appdata\\local\\temp\\") || lp.starts_with(r"c:\\windows\\temp\\"))
                    && (lp.contains("vpn") || lp.contains("proxy") || lp.contains("tor") || lp.contains("psiphon") || lp.contains("wireguard") || lp.contains("openvpn"))
                {
                    proc_info.kill();
                    write_log(
                        "app_blocked",
                        &format!("{} (PID {})", pname_raw, pid.as_u32()),
                        "منع تشغيل برنامج VPN أو بروكسي محمول من مجلد Temp.",
                        "Portable Guard",
                        "critical",
                    );
                }
            }
        }
    }

    if usage_changed {
        save_usage(&usage);
    }
}

fn enforce_vpn_adapters(policy: &HisnPolicy) {
    if !policy.vpn.kill_tunnel_interfaces {
        return;
    }
    let prefixes: Vec<String> = if policy.vpn.blocked_interfaces.is_empty() {
        vec!["tun".into(), "tap".into(), "wg".into(), "ppp".into(), "proton".into(), "nordlynx".into(), "mullvad".into(), "wintun".into(), "warp".into()]
    } else {
        policy.vpn.blocked_interfaces.iter().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect()
    };
    let joined = prefixes
        .iter()
        .map(|p| format!("'{}'", p.replace('\\'', "")))
        .collect::<Vec<_>>()
        .join(",");
    let ps = format!(
        "$p=@({joined}); Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Up' }} | ForEach-Object {{ $n=$_.Name.ToLower(); $d=$_.InterfaceDescription.ToLower(); if (($p | Where-Object {{ $n.StartsWith($_) }}).Count -gt 0 -or $d -match 'wireguard|openvpn|wintun|protonvpn|nordlynx|mullvad|cloudflare warp|psiphon') {{ Disable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue }} }}"
    );
    let _ = run_hidden("powershell.exe", &["-NoProfile", "-Command", &ps]);
}

fn check_clock_tamper(policy: &HisnPolicy, start_mono: Instant, prev: &mut Option<(i64, u64)>) {
    if !policy.tamper.prevent_clock_tamper {
        return;
    }
    let wall = Utc::now().timestamp();
    let mono = start_mono.elapsed().as_secs();
    if let Some((pw, pm)) = *prev {
        let mono_delta = mono.saturating_sub(pm) as i64;
        let wall_delta = wall - pw;
        if wall_delta < -120 || (wall_delta - mono_delta).abs() > 300 {
            write_log(
                "clock_tamper",
                "system-clock",
                "رصد قفزة غير طبيعية في ساعة النظام — تفعيل المزامنة التلقائية w32time.",
                "Clock Guard",
                "critical",
            );
            let _ = run_hidden("sc.exe", &["start", "w32time"]);
            let _ = run_hidden("w32tm", &["/resync", "/force"]);
        }
    }
    *prev = Some((wall, mono));
    let _ = fs::write(STATE_PATH, format!(r#"{{"wall":{wall},"mono":{mono}}}"#));
}

fn check_auto_escalation(policy: &mut HisnPolicy) {
    if !policy.tamper.auto_escalate_enabled {
        return;
    }
    let now = now_ms();
    if policy.strict_lock_until.map(|u| u > now).unwrap_or(false) {
        return;
    }
    let cutoff = Utc::now() - chrono::Duration::hours(1);
    let count = read_logs(300)
        .into_iter()
        .filter(|ev| {
            matches!(ev.ev_type.as_str(), "app_blocked" | "vpn_blocked" | "tamper_attempt")
                && chrono::DateTime::parse_from_rfc3339(&ev.timestamp)
                    .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                    .unwrap_or(false)
        })
        .count() as u32;

    if count >= policy.tamper.auto_escalate_threshold.max(1) {
        let mins = policy.tamper.auto_escalate_minutes.max(5) as i64;
        policy.strict_lock_until = Some(now + mins * 60_000);
        let _ = save_policy(policy);
        write_log(
            "auto_escalation",
            "hisn-daemon",
            &format!("تم تفعيل القفل الصارم تلقائيًا لمدة {mins} دقيقة بعد {count} محاولات تجاوز."),
            "Auto-Escalation",
            "critical",
        );
    }
}

pub fn run_daemon() {
    let mut sys = System::new_all();
    let start_mono = Instant::now();
    let mut clock_prev: Option<(i64, u64)> = None;

    if let Some(p) = load_policy() {
        apply_firewall_rules(&p);
    }
    write_log(
        "policy_change",
        "hisn-windows.exe",
        "بدأ تشغيل حارس Rust الأصلي فائق السرعة بنجاح.",
        "Rust Daemon",
        "info",
    );

    let mut tick: u64 = 0;
    loop {
        if let Some(mut policy) = load_policy() {
            let sched_active = is_schedule_active(&policy);
            enforce_processes(&mut sys, &policy, sched_active);
            if tick % 3 == 0 {
                enforce_vpn_adapters(&policy);
            }
            if tick % 5 == 0 {
                guard_hosts_integrity(&policy);
            }
            if tick % 10 == 0 {
                check_clock_tamper(&policy, start_mono, &mut clock_prev);
                check_auto_escalation(&mut policy);
            }
            if tick % 20 == 0 && policy.vpn.enforce_windows_firewall && count_firewall_rules() == 0 {
                apply_firewall_rules(&policy);
            }
        }
        tick = tick.wrapping_add(1);
        thread::sleep(Duration::from_millis(800));
    }
}

pub fn run_watchdog() {
    let mut sys = System::new_all();
    sys.refresh_processes();
    let daemon_running = sys
        .processes()
        .values()
        .any(|p| p.name().eq_ignore_ascii_case("hisn-windows.exe") && p.cmd().iter().any(|c| c == "--daemon"));
    let ui_running = sys
        .processes()
        .values()
        .any(|p| p.name().eq_ignore_ascii_case("hisn-windows.exe") && p.cmd().iter().any(|c| c == "--ui-server"));

    if !daemon_running {
        let _ = run_hidden("schtasks", &["/Run", "/TN", "HisnWindowsDaemon"]);
    }
    if !ui_running {
        let _ = run_hidden("schtasks", &["/Run", "/TN", "HisnWindowsUiServer"]);
    }
    if let Some(policy) = load_policy() {
        guard_hosts_integrity(&policy);
        if policy.vpn.enforce_windows_firewall && count_firewall_rules() == 0 {
            apply_firewall_rules(&policy);
        }
    }
}
`;
}

function buildUiServerRs(): string {
  return `use crate::browser::apply_browser_and_ifeo;
use crate::config::{
    load_policy, normalize_domain, now_ms, read_logs, save_policy, write_log, SiteRule,
};
use crate::crypto::{create_admin_auth, is_hard_lock_active, verify_admin_secret};
use crate::firewall::count_firewall_rules;
use crate::hosts::apply_hosts_and_dns;
use serde_json::{json, Value};
use std::io::Read;
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Response, Server};

const UI_HTML: &str = include_str!("../ui.html");

fn json_response(val: Value, status: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    let hdr = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]).unwrap();
    Response::from_data(body).with_status_code(status).with_header(hdr)
}

fn html_response(html: &str, status: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    let hdr = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
    Response::from_data(html.as_bytes().to_vec()).with_status_code(status).with_header(hdr)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn run_ui_server() {
    let Ok(server) = Server::http("127.0.0.1:47820") else {
        return;
    };
    let session = Arc::new(Mutex::new((String::new(), 0i64)));

    for mut req in server.incoming_requests() {
        let url_str = req.url().to_string();
        let (path, query) = url_str.split_once('?').unwrap_or((url_str.as_str(), ""));
        let method = req.method().clone();
        let token_hdr = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Hisn-Token"))
            .map(|h| h.value.as_str().to_string())
            .unwrap_or_default();

        let is_unlocked = {
            let st = session.lock().unwrap();
            !st.0.is_empty() && token_hdr == st.0 && now_ms() < st.1
        };

        if method == Method::Get && (path == "/" || path == "/index.html") {
            let _ = req.respond(html_response(UI_HTML, 200));
            continue;
        }

        if method == Method::Get && path == "/blocked" {
            let policy = load_policy();
            let domain = query
                .split('&')
                .find_map(|p| p.strip_prefix("domain="))
                .unwrap_or("");
            let msg = policy
                .as_ref()
                .map(|p| p.tamper.block_page_message.as_str())
                .unwrap_or("هذا الموقع محظور لحماية تركيزك.");
            let html = format!(
                "<!doctype html><html lang='ar' dir='rtl'><head><meta charset='utf-8'><title>موقع محظور — حصن ويندوز</title><style>body{{font-family:'Segoe UI',Tahoma,sans-serif;background:#0B111B;color:#F1F5F9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}.card{{max-width:460px;background:#121B29;border:1px solid #223047;border-radius:12px;padding:32px;text-align:center}}h1{{font-size:22px;margin:0 0 10px}}p{{color:#CBD5E1;font-size:14px}}.dom{{font-family:Consolas,monospace;color:#5B8AD6;direction:ltr;display:inline-block;margin:8px 0}}</style></head><body><div class='card'><h1>حصن ويندوز (Rust) — موقع محظور</h1><div class='dom'>{}</div><p>{}</p></div></body></html>",
                escape_html(domain),
                escape_html(msg)
            );
            let _ = req.respond(html_response(&html, 200));
            continue;
        }

        if method == Method::Get && path == "/api/state" {
            let policy = load_policy();
            let has_pw = policy.as_ref().map(|p| p.admin_auth.has_password).unwrap_or(false);
            let payload = json!({
                "windowsCaption": "Windows 10 (Rust Native)",
                "serviceActive": true,
                "firewallRuleCount": count_firewall_rules(),
                "hasPassword": has_pw,
                "unlocked": is_unlocked,
                "policy": policy,
                "logs": read_logs(100),
            });
            let _ = req.respond(json_response(payload, 200));
            continue;
        }

        let mut body_str = String::new();
        let _ = req.as_reader().read_to_string(&mut body_str);
        let body: Value = serde_json::from_str(&body_str).unwrap_or(json!({}));

        if method == Method::Post && path == "/api/auth/setup" {
            let Some(mut policy) = load_policy() else {
                let _ = req.respond(json_response(json!({"error":"policy missing"}), 500));
                continue;
            };
            if policy.admin_auth.has_password {
                let _ = req.respond(json_response(json!({"error":"كلمة المرور مضبوطة بالفعل."}), 403));
                continue;
            }
            let pw = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if pw.len() < 8 {
                let _ = req.respond(json_response(json!({"error":"كلمة المرور يجب أن تكون 8 أحرف على الأقل."}), 400));
                continue;
            }
            policy.admin_auth = create_admin_auth(pw, None);
            let _ = save_policy(&mut policy);
            write_log("policy_change", "adminAuth", "تعيين كلمة مرور المشرف.", "Rust UI", "info");
            let _ = req.respond(json_response(json!({"ok": true}), 200));
            continue;
        }

        if method == Method::Post && path == "/api/auth/unlock" {
            let Some(policy) = load_policy() else {
                let _ = req.respond(json_response(json!({"error":"policy missing"}), 500));
                continue;
            };
            let sec = body.get("secret").and_then(|v| v.as_str()).unwrap_or("");
            let hard = is_hard_lock_active(&policy);
            if verify_admin_secret(&policy, sec, hard) {
                let tok = format!("{:x}{:x}", rand::random::<u64>(), now_ms());
                *session.lock().unwrap() = (tok.clone(), now_ms() + 15 * 60_000);
                write_log("auth_unlocked", "local-ui", "فتح جلسة المشرف لمدة 15 دقيقة.", "PBKDF2 Gate", "warn");
                let _ = req.respond(json_response(json!({"ok": true, "token": tok}), 200));
            } else {
                write_log("auth_failed", "local-ui", "محاولة دخول مشرف خاطئة.", "PBKDF2 Gate", "critical");
                let _ = req.respond(json_response(json!({"error":"كلمة المرور غير صحيحة."}), 401));
            }
            continue;
        }

        if method == Method::Post && path == "/api/auth/logout" {
            *session.lock().unwrap() = (String::new(), 0);
            let _ = req.respond(json_response(json!({"ok": true}), 200));
            continue;
        }

        if method == Method::Post && path == "/api/policy/toggle-site" {
            let Some(mut policy) = load_policy() else {
                let _ = req.respond(json_response(json!({"error":"policy missing"}), 500));
                continue;
            };
            if policy.admin_auth.has_password && !is_unlocked {
                let _ = req.respond(json_response(json!({"error":"يلزم فتح جلسة المشرف أولًا."}), 401));
                continue;
            }
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            for s in &mut policy.sites {
                if s.id == id {
                    s.enabled = !s.enabled;
                }
            }
            let _ = save_policy(&mut policy);
            let _ = apply_hosts_and_dns(&policy);
            apply_browser_and_ifeo(&policy);
            let _ = req.respond(json_response(json!({"ok": true}), 200));
            continue;
        }

        if method == Method::Post && path == "/api/policy/add-site" {
            let Some(mut policy) = load_policy() else {
                let _ = req.respond(json_response(json!({"error":"policy missing"}), 500));
                continue;
            };
            if policy.admin_auth.has_password && !is_unlocked {
                let _ = req.respond(json_response(json!({"error":"يلزم فتح جلسة المشرف أولًا."}), 401));
                continue;
            }
            let raw_dom = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let Some(dom) = normalize_domain(raw_dom) else {
                let _ = req.respond(json_response(json!({"error":"نطاق غير صالح."}), 400));
                continue;
            };
            let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("always").to_string();
            policy.sites.insert(
                0,
                SiteRule {
                    id: format!("site-{}", now_ms()),
                    domain: dom.clone(),
                    category: "custom".to_string(),
                    enabled: true,
                    mode,
                    daily_limit_minutes: 0,
                    used_today_minutes: 0,
                    include_subdomains: true,
                    note: None,
                },
            );
            let _ = save_policy(&mut policy);
            let _ = apply_hosts_and_dns(&policy);
            apply_browser_and_ifeo(&policy);
            write_log("policy_change", &dom, "إضافة موقع محظور من اللوحة المحلية.", "Rust UI", "info");
            let _ = req.respond(json_response(json!({"ok": true}), 200));
            continue;
        }

        let _ = req.respond(json_response(json!({"error":"Not Found"}), 404));
    }
}
`;
}

function buildMainRs(): string {
  return `mod anti_uninstall;
mod browser;
mod config;
mod crypto;
mod daemon;
mod firewall;
mod hosts;
mod ui_server;

use anti_uninstall::{
    apply_service_dacl_and_recovery, apply_uninstall_registry_lock, register_tasks_and_autostart,
    remove_anti_uninstall_artifacts, set_file_lock,
};
use browser::{apply_browser_and_ifeo, remove_browser_and_ifeo};
use config::{
    is_admin, load_policy, read_logs, run_hidden, save_policy, write_log, DATA_DIR,
    DEFAULT_POLICY_JSON, EXE_PATH, HOSTS_ORIG_PATH, HOSTS_PATH, INSTALL_DIR, POLICY_PATH,
    WATCHDOG_EXE_PATH,
};
use crypto::{is_hard_lock_active, verify_admin_secret};
use daemon::{run_daemon, run_watchdog};
use firewall::{apply_firewall_rules, count_firewall_rules, remove_firewall_rules};
use hosts::apply_hosts_and_dns;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;
use ui_server::run_ui_server;

fn prompt_secret(label: &str) -> String {
    print!("{label}: ");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim().to_string()
}

fn cmd_install() {
    if !is_admin() {
        eprintln!("✗ يرجى تشغيل المثبّت كمسؤول (Run as Administrator).");
        std::process::exit(1);
    }
    println!("=== تثبيت حصن ويندوز (Rust Native EXE) ===");

    set_file_lock(false);
    let _ = fs::create_dir_all(INSTALL_DIR);
    let _ = fs::create_dir_all(DATA_DIR);

    if let Ok(cur_exe) = env::current_exe() {
        if cur_exe.to_string_lossy().to_lowercase() != EXE_PATH.to_lowercase() {
            let _ = fs::copy(&cur_exe, EXE_PATH);
        }
        let _ = fs::copy(EXE_PATH, WATCHDOG_EXE_PATH);
    }

    let mut policy: config::HisnPolicy = serde_json::from_str(DEFAULT_POLICY_JSON)
        .expect("Embedded policy.json must be valid JSON");
    if !Path::new(POLICY_PATH).exists() {
        let _ = save_policy(&mut policy);
    } else if let Some(existing) = load_policy() {
        policy = existing;
    }

    println!("[1/5] تطبيق ملف hosts وحظر DNS...");
    let _ = apply_hosts_and_dns(&policy);

    println!("[2/5] تطبيق قواعد Windows Defender Firewall...");
    apply_firewall_rules(&policy);

    println!("[3/5] تطبيق سياسات المتصفحات وقفل IFEO...");
    apply_browser_and_ifeo(&policy);

    println!("[4/5] تسجيل المهام التلقائية والحارس المزدوج...");
    register_tasks_and_autostart(&policy);
    apply_uninstall_registry_lock(&policy);
    apply_service_dacl_and_recovery(&policy);

    println!("[5/5] تفعيل حماية الملفات ضد التعديل والحذف...");
    if policy.tamper.immutable_configs {
        set_file_lock(true);
    }

    write_log(
        "policy_change",
        "install",
        "اكتمل تثبيت حصن ويندوز بنسخة Rust الأصلية.",
        "Installer",
        "info",
    );

    println!("✓ اكتمل التثبيت بنجاح!");
    println!("  لوحة التحكم المحلية: http://127.0.0.1:47820/");
    if policy.tamper.prevent_uninstall {
        println!("  ⚠ وضع منع إلغاء التثبيت المطلق مفعّل.");
    }
    let _ = run_hidden("cmd", &["/C", "start", "", "http://127.0.0.1:47820/"]);
}

fn cmd_status() {
    let Some(policy) = load_policy() else {
        println!("حصن ويندوز غير مثبّت بعد. شغّل: hisn-windows.exe --install");
        return;
    };
    println!("=== حالة حصن ويندوز (Rust Native) ===");
    println!("الملف الشخصي: {}", policy.profile_name);
    println!("المواقع المحظورة: {}", policy.sites.iter().filter(|s| s.enabled).count());
    println!("التطبيقات المراقبة: {}", policy.apps.iter().filter(|a| a.enabled).count());
    println!("قواعد Firewall النشطة: {}", count_firewall_rules());
    println!(
        "منع إلغاء التثبيت المطلق: {}",
        if policy.tamper.prevent_uninstall { "مفعّل ومقفل" } else { "معطّل" }
    );
}

fn cmd_uninstall() {
    if !is_admin() {
        eprintln!("✗ يلزم التشغيل كمسؤول (Run as Administrator).");
        std::process::exit(1);
    }
    let Some(policy) = load_policy() else {
        println!("لا توجد نسخة مثبّتة.");
        return;
    };

    if policy.tamper.prevent_uninstall {
        write_log(
            "tamper_attempt",
            "uninstall",
            "محاولة إلغاء تثبيت أثناء تفعيل وضع منع إلغاء التثبيت المطلق.",
            "Anti-Uninstall Guard",
            "critical",
        );
        eprintln!("✗ إلغاء التثبيت مرفوض تمامًا: ميزة «منع إلغاء التثبيت المطلق» مفعّلة في السياسة.");
        std::process::exit(2);
    }

    let hard = is_hard_lock_active(&policy);
    if policy.admin_auth.has_password {
        let sec = prompt_secret(if hard {
            "القفل النهائي نشط — أدخل مفتاح الاسترداد"
        } else {
            "أدخل كلمة مرور المشرف لإزالة البرنامج"
        });
        if !verify_admin_secret(&policy, &sec, hard) {
            write_log("auth_failed", "uninstall", "كلمة مرور خاطئة عند محاولة الإزالة.", "PBKDF2 Gate", "critical");
            eprintln!("✗ كلمة المرور أو مفتاح الاسترداد غير صحيح.");
            std::process::exit(1);
        }
    }

    remove_anti_uninstall_artifacts();
    remove_firewall_rules();
    remove_browser_and_ifeo(Some(&policy));
    if Path::new(HOSTS_ORIG_PATH).exists() {
        let _ = fs::copy(HOSTS_ORIG_PATH, HOSTS_PATH);
        let _ = run_hidden("ipconfig", &["/flushdns"]);
    }
    println!("✓ تمت إزالة حصن ويندوز واستعادة ملف hosts وإعدادات المتصفحات.");
}

fn cmd_unlock() {
    if !is_admin() {
        eprintln!("✗ يلزم التشغيل كمسؤول.");
        std::process::exit(1);
    }
    let Some(policy) = load_policy() else { return };
    if policy.tamper.prevent_uninstall {
        eprintln!("✗ وضع منع إلغاء التثبيت المطلق مفعّل — لا يمكن تعطيل الحماية.");
        std::process::exit(2);
    }
    let hard = is_hard_lock_active(&policy);
    let sec = prompt_secret("أدخل كلمة مرور المشرف أو مفتاح الاسترداد");
    if !verify_admin_secret(&policy, &sec, hard) {
        eprintln!("✗ كلمة المرور غير صحيحة.");
        std::process::exit(1);
    }
    if policy.tamper.cooldown_minutes > 0 {
        println!("فترة التهدئة: {} دقيقة...", policy.tamper.cooldown_minutes);
        thread::sleep(Duration::from_secs(policy.tamper.cooldown_minutes as u64 * 60));
    }
    set_file_lock(false);
    let _ = run_hidden("schtasks", &["/End", "/TN", "HisnWindowsWatchdog"]);
    let _ = run_hidden("schtasks", &["/End", "/TN", "HisnWindowsDaemon"]);
    println!("✓ تم فك القفل المؤقت. أعد التفعيل بأمر: hisn-windows.exe --lock");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "--install" => cmd_install(),
        "--daemon" => run_daemon(),
        "--watchdog" => run_watchdog(),
        "--ui-server" => run_ui_server(),
        "--status" => cmd_status(),
        "--logs" => {
            for ev in read_logs(40) {
                println!("[{}] [{}] {} | {} — {}", ev.timestamp, ev.severity, ev.ev_type, ev.target, ev.detail);
            }
        }
        "--unlock" => cmd_unlock(),
        "--lock" => {
            if let Some(p) = load_policy() {
                set_file_lock(p.tamper.immutable_configs);
                register_tasks_and_autostart(&p);
                println!("✓ تم إعادة تفعيل القفل الصارم.");
            }
        }
        "--uninstall" => cmd_uninstall(),
        "--open" => {
            let _ = run_hidden("cmd", &["/C", "start", "", "http://127.0.0.1:47820/"]);
        }
        _ => {
            if Path::new(POLICY_PATH).exists() {
                let _ = run_hidden("cmd", &["/C", "start", "", "http://127.0.0.1:47820/"]);
            } else {
                cmd_install();
            }
        }
    }
}
`;
}

function buildWindowsBat(): string {
  return toCrlf(`@echo off
chcp 65001 >nul
title حصن ويندوز — بناء ملف HisnWindows-Setup.exe بلغة Rust

where cargo >nul 2>&1
if %errorLevel% neq 0 (
  echo [1/3] لم يتم العثور على Rust — جاري التثبيت تلقائيًا عبر winget...
  winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements
  set "PATH=%USERPROFILE%\\.cargo\\bin;%PATH%"
)

where cargo >nul 2>&1
if %errorLevel% neq 0 (
  echo [خطأ] يرجى تثبيت Rust يدويًا من https://rustup.rs ثم إعادة تشغيل هذا الملف.
  pause
  exit /b 1
)

echo [2/3] جاري بناء النسخة الأسرع (Release + FAT LTO)...
cargo build --release
if %errorLevel% neq 0 (
  echo [خطأ] فشل البناء — تأكد من تثبيت Visual Studio Build Tools (C++).
  pause
  exit /b 1
)

if not exist dist mkdir dist
copy /Y "target\\release\\hisn-windows.exe" "dist\\HisnWindows-Setup.exe" >nul
echo.
echo [3/3] ✓ تم بناء الملف بنجاح: dist\\HisnWindows-Setup.exe
echo للتثبيت شغّل: dist\\HisnWindows-Setup.exe --install  (كمسؤول)
pause
`);
}

function buildGitHubWorkflow(): string {
  return `name: Build Hisn Windows EXE (Rust)

on:
  push:
    branches: [ main, master ]
  workflow_dispatch:

jobs:
  build-windows:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          targets: x86_64-pc-windows-msvc
      - name: Build ultra-fast release EXE
        run: cargo build --release --target x86_64-pc-windows-msvc
      - name: Package EXE
        run: |
          New-Item -ItemType Directory -Path dist -Force
          Copy-Item target/x86_64-pc-windows-msvc/release/hisn-windows.exe dist/HisnWindows-Setup.exe
      - uses: actions/upload-artifact@v4
        with:
          name: HisnWindows-Setup-exe
          path: dist/HisnWindows-Setup.exe
`;
}

function buildReadmeAr(policy: HisnPolicy): string {
  return `# حصن ويندوز (Rust Native EXE) — الإصدار ${policy.version}

مشروع Rust جاهز للبناء كملف تنفيذي واحد فائق السرعة \`HisnWindows-Setup.exe\` يعمل على Windows 10 دون الحاجة لأي بيئة تشغيل خارجية (بدون Python وبدون PowerShell في وقت التشغيل لحارس العمليات).

## المميزات المُفعَّلة في السياسة الحالية
- **المواقع المحظورة:** ${policy.sites.filter((s) => s.enabled).length} موقع
- **التطبيقات المراقبة:** ${policy.apps.filter((a) => a.enabled).length} تطبيق
- **منع إلغاء التثبيت المطلق:** ${policy.tamper.preventUninstall ? 'مفعّل' : 'معطّل'}
- **جدار حماية Windows Firewall:** ${policy.vpn.enforceWindowsFirewall ? 'مفعّل' : 'معطّل'}
- **كلمة مرور المشرف:** ${policy.adminAuth.hasPassword ? 'مشفّرة بـ PBKDF2-SHA256 (120,000 دورة)' : 'غير مضبوطة'}

## طريقة بناء ملف \`HisnWindows-Setup.exe\`

### الطريقة 1: على جهاز Windows 10 مباشرةً
1. فك ضغط هذا الملف في مجلد واحد.
2. شغّل \`build-exe.bat\` — سيقوم بتثبيت Rust (إذا لم يكن مثبّتًا) وبناء \`dist\\HisnWindows-Setup.exe\` بأعلى تحسينات السرعة (\`opt-level=3\`, \`lto=fat\`, \`strip=true\`).
3. كليك يمين على \`dist\\HisnWindows-Setup.exe\` ← Run as Administrator (أو شغّل \`HisnWindows-Setup.exe --install\`).

### الطريقة 2: البناء السحابي عبر GitHub Actions (بدون تثبيت Rust محليًا)
1. ارفع محتويات هذا المجلد إلى مستودع GitHub.
2. افتح تبويب **Actions** ← **Build Hisn Windows EXE (Rust)** ← حمّل ملف \`HisnWindows-Setup.exe\` الجاهز.

## ملاحظة تقنية مهمة حول «منع إلغاء التثبيت المطلق»
يفعّل الوضع \`preventUninstall: true\` الطبقات التالية على Windows 10:
- رفض أمر \`--uninstall\` و \`--unlock\` داخل التطبيق نفسه.
- إخفاء وحماية مدخل إلغاء التثبيت من لوحة التحكم (\`NoRemove=1\`, \`NoModify=1\`, \`NoRepair=1\`, \`SystemComponent=1\`).
- قفل صلاحيات ملفات البرنامج ومجلد البيانات بـ \`icacls /deny\`.
- قفل صلاحيات الخدمة \`DACL\` ضد الإيقاف والحذف (\`sc sdset\`).
- حارس مزدوج (\`hisn-windows.exe --daemon\` + \`hisn-watchdog.exe\`) يعيد تشغيل نفسه كل دقيقة.
- إيقاف أوامر \`taskkill\` و \`sc delete\` و \`schtasks /delete\` التي تستهدف الحصن.

> ملاحظة: لا يمكن لأي برنامج في مساحة المستخدم على Windows إيقاف من يملك وصولًا فيزيائيًا للقرص (مثل الوضع الآمن Safe Mode أو إعادة تثبيت الويندوز أو الفلاشة الخارجية). احتفظ بنسخة من ملف \`policy.json\` في مكان آمن.
`;
}

export function generateRustProjectFiles(policy: HisnPolicy): RustFileMap {
  const safePolicy: HisnPolicy = {
    ...policy,
    updatedAt: new Date().toISOString(),
  };

  return {
    'Cargo.toml': buildCargoToml(),
    'policy.json': JSON.stringify(safePolicy, null, 2),
    'ui.html': HISN_UI_HTML,
    'src/main.rs': buildMainRs(),
    'src/config.rs': buildConfigRs(),
    'src/crypto.rs': buildCryptoRs(),
    'src/hosts.rs': buildHostsRs(),
    'src/firewall.rs': buildFirewallRs(),
    'src/browser.rs': buildBrowserRs(),
    'src/anti_uninstall.rs': buildAntiUninstallRs(),
    'src/daemon.rs': buildDaemonRs(),
    'src/ui_server.rs': buildUiServerRs(),
    'build-exe.bat': buildWindowsBat(),
    '.github/workflows/build-exe.yml': buildGitHubWorkflow(),
    'README-AR.md': buildReadmeAr(safePolicy),
  };
}

export async function downloadRustProjectZip(policy: HisnPolicy): Promise<void> {
  const files = generateRustProjectFiles(policy);
  const zip = new JSZip();
  for (const [path, content] of Object.entries(files)) {
    zip.file(path, content);
  }
  const blob = await zip.generateAsync({ type: 'blob', compression: 'DEFLATE' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'hisn-windows-rust.zip';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
