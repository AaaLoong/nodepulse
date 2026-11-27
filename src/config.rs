use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

fn default_trusted_proxies() -> Vec<String> {
    vec!["127.0.0.1".to_string(), "::1".to_string()]
}

fn default_protected_ports() -> Vec<u16> {
    vec![2096, 3097, 5201, 8443, 9999, 10085, 18080, 25774, 38443, 45153, 45222]
}

fn default_tz_offset_secs() -> i32 {
    8 * 3600 // Asia/Shanghai (UTC+8)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub data_dir: String,
    pub db_path: String,
    pub sub_listen: String,
    pub admin_listen: String,
    /// Hidden URL prefix for admin panel behind nginx, e.g. "/np-a1b2c3d4" or "" for local dev
    pub admin_base_path: String,
    pub xray_bin: String,
    pub xray_config_path: String,
    pub xray_api_addr: String,
    pub hysteria_bin: String,
    pub hysteria_config_path: String,
    pub hysteria_stats_addr: String,
    pub cert_fullchain_path: String,
    pub cert_privkey_path: String,
    pub public_host: String,
    pub public_sub_port: u16,
    pub region_label: String,
    pub raw_prefix: String,
    pub clash_prefix: String,
    /// Set true in local dev/preview mode to skip systemd reload calls
    #[serde(default)]
    pub dry_run: bool,
    /// Trusted reverse proxy peer IPs allowed to supply X-Real-IP / X-Forwarded-For
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    /// Server-side ports blocked when accessed via host public IP from proxy clients (SEC-01)
    #[serde(default = "default_protected_ports")]
    pub protected_ports: Vec<u16>,
    /// Business timezone offset in seconds (default +28800 = Asia/Shanghai)
    #[serde(default = "default_tz_offset_secs")]
    pub business_tz_offset_secs: i32,
    /// Optional explicit server public IPs for SEC-01 self-access blocking; auto-detected if empty
    #[serde(default)]
    pub self_ips: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            data_dir: "/var/lib/nodepulse".to_string(),
            db_path: "/var/lib/nodepulse/nodepulse.db".to_string(),
            sub_listen: "127.0.0.1:3097".to_string(),
            admin_listen: "127.0.0.1:18080".to_string(),
            admin_base_path: "".to_string(),
            xray_bin: "/usr/local/bin/xray".to_string(),
            xray_config_path: "/usr/local/etc/xray/config.json".to_string(),
            xray_api_addr: "127.0.0.1:10085".to_string(),
            hysteria_bin: "/usr/local/bin/hysteria".to_string(),
            hysteria_config_path: "/etc/hysteria/config.yaml".to_string(),
            hysteria_stats_addr: "127.0.0.1:9999".to_string(),
            cert_fullchain_path: "/etc/letsencrypt/live/node.example.com/fullchain.pem".to_string(),
            cert_privkey_path: "/etc/letsencrypt/live/node.example.com/privkey.pem".to_string(),
            public_host: "node.example.com".to_string(),
            public_sub_port: 2096,
            region_label: "Default · node.example.com".to_string(),
            raw_prefix: "/sub/".to_string(),
            clash_prefix: "/clash/".to_string(),
            dry_run: false,
            trusted_proxies: default_trusted_proxies(),
            protected_ports: default_protected_ports(),
            business_tz_offset_secs: default_tz_offset_secs(),
            self_ips: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {}", path.display(), e))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse config {}: {}", path.display(), e))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::cores::write_private_file_atomic(path, body.as_bytes())
    }

    pub fn normalized_base_path(&self) -> String {
        let trimmed = self.admin_base_path.trim().trim_matches('/');
        if trimmed.is_empty() {
            String::new()
        } else {
            format!("/{}", trimmed)
        }
    }

    pub fn all_protected_ports(&self) -> Vec<u16> {
        let mut ports = self.protected_ports.clone();
        ports.push(self.public_sub_port);
        for addr in [
            &self.sub_listen,
            &self.admin_listen,
            &self.xray_api_addr,
            &self.hysteria_stats_addr,
        ] {
            if let Some((_, p)) = addr.rsplit_once(':') {
                if let Ok(port) = p.parse::<u16>() {
                    if port > 0 {
                        ports.push(port);
                    }
                }
            }
        }
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}
