use chrono::Utc;
use rand::{distributions::Alphanumeric, rngs::OsRng, Rng};
use serde::Serialize;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::auth::hash_password;
use crate::config::AppConfig;
use crate::cores::{write_private_file_atomic, ApplyCoordinator};
use crate::db::{Database, Inbound};
use crate::validate::{generate_reality_keypair, verify_tls_cert_and_key};

pub const MIN_INIT_PASSWORD_LEN: usize = 12;
pub const MAX_INIT_PASSWORD_LEN: usize = 128;

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub config_path: PathBuf,
    pub domain: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub data_dir: PathBuf,
    pub xray_bin: String,
    pub xray_config_path: PathBuf,
    pub hysteria_bin: String,
    pub hysteria_config_path: PathBuf,
    pub admin_listen: String,
    pub sub_listen: String,
    pub panel_port: u16,
    pub sub_port: u16,
    pub fallback_dest: String,
    pub region_label: String,
    pub admin_user: String,
    pub password_file: Option<PathBuf>,
    pub password_stdin: bool,
    pub credentials_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitInboundSummary {
    pub tag: String,
    pub protocol: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    pub ok: bool,
    pub config_path: String,
    pub data_dir: String,
    pub db_path: String,
    pub public_host: String,
    pub region_label: String,
    pub admin_username: String,
    pub admin_base_path: String,
    pub raw_prefix: String,
    pub clash_prefix: String,
    pub panel_port: u16,
    pub sub_port: u16,
    pub cert_fullchain_path: String,
    pub cert_privkey_path: String,
    pub xray_config_path: String,
    pub hysteria_config_path: String,
    pub hysteria_enabled: bool,
    pub hysteria_running: bool,
    pub users_count: usize,
    pub clients_count: usize,
    pub inbounds: Vec<InitInboundSummary>,
    pub access_analytics_enabled: bool,
    pub password_source: String,
    pub credentials_file: Option<String>,
}

fn random_alnum_chars(len: usize, lowercase_only: bool) -> String {
    let mut s = String::with_capacity(len);
    for ch in OsRng.sample_iter(&Alphanumeric).take(len).map(char::from) {
        if lowercase_only {
            s.push(ch.to_ascii_lowercase());
        } else {
            s.push(ch);
        }
    }
    s
}

fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill(&mut buf[..]);
    hex::encode(buf)
}

pub fn generate_random_password(len: usize) -> String {
    random_alnum_chars(len.max(MIN_INIT_PASSWORD_LEN), false)
}

pub fn validate_domain_hostname(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 253 {
        return Err("domain must be 1-253 characters".to_string());
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("domain must not contain whitespace or control characters".to_string());
    }
    if raw.parse::<IpAddr>().is_ok() {
        return Err("domain must be a DNS hostname, not a raw IP address".to_string());
    }
    if raw.starts_with('.') || raw.ends_with('.') || !raw.contains('.') {
        return Err("domain must be a valid FQDN (e.g. node.example.com)".to_string());
    }
    let labels: Vec<&str> = raw.split('.').collect();
    for lbl in &labels {
        if lbl.is_empty() || lbl.len() > 63 {
            return Err(format!("invalid DNS label length in domain '{}'", raw));
        }
        let bytes = lbl.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(format!("DNS label '{}' cannot start or end with '-'", lbl));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(format!("domain '{}' contains invalid hostname characters", raw));
        }
    }
    if let Some(tld) = labels.last() {
        if tld.bytes().all(|b| b.is_ascii_digit()) {
            return Err("domain TLD cannot be all-numeric".to_string());
        }
    }
    Ok(raw.to_ascii_lowercase())
}

fn validate_no_control_chars(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{} cannot be empty", label));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(format!("{} must not contain control characters", label));
    }
    Ok(())
}

fn validate_password(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.chars().count() < MIN_INIT_PASSWORD_LEN {
        return Err(format!(
            "admin password must be at least {} characters",
            MIN_INIT_PASSWORD_LEN
        ));
    }
    if trimmed.len() > MAX_INIT_PASSWORD_LEN {
        return Err(format!(
            "admin password must not exceed {} bytes",
            MAX_INIT_PASSWORD_LEN
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("admin password must not contain control characters".to_string());
    }
    if trimmed.trim().is_empty() {
        return Err("admin password cannot be whitespace-only".to_string());
    }
    Ok(trimmed.to_string())
}

fn read_private_password_file(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect password file {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "password file {} must not be a symbolic link",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "password file {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "password file {} has overly permissive mode {:04o}; require 0600 or 0400",
                path.display(),
                mode
            ));
        }
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read password file {}: {}", path.display(), e))?;
    validate_password(&content)
}

fn parse_host_port(label: &str, raw: &str) -> Result<u16, String> {
    validate_no_control_chars(label, raw)?;
    if raw.chars().any(|c| c.is_whitespace()) {
        return Err(format!("{} must not contain whitespace", label));
    }
    let (host, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("{} must be in host:port format", label))?;
    if host.is_empty() {
        return Err(format!("{} missing host", label));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("{} has invalid port '{}'", label, port_str))?;
    if port == 0 {
        return Err(format!("{} port must be 1-65535", label));
    }
    Ok(port)
}

fn parse_flag_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx + 1)
        .cloned()
        .ok_or_else(|| format!("{} requires a value", flag))
}

pub fn parse_init_args(args: &[String]) -> Result<InitOptions, String> {
    let mut config_path = PathBuf::from("/etc/nodepulse/config.json");
    let mut domain = String::new();
    let mut cert_path: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut data_dir = PathBuf::from("/var/lib/nodepulse");
    let mut xray_bin = "/usr/local/bin/xray".to_string();
    let mut xray_config_path = PathBuf::from("/usr/local/etc/xray/config.json");
    let mut hysteria_bin = "/usr/local/bin/hysteria".to_string();
    let mut hysteria_config_path = PathBuf::from("/etc/hysteria/config.yaml");
    let mut admin_listen = "127.0.0.1:18080".to_string();
    let mut sub_listen = "127.0.0.1:3097".to_string();
    let mut panel_port: u16 = 8443;
    let mut sub_port: u16 = 2096;
    let mut fallback_dest = "127.0.0.1:45153".to_string();
    let mut region_label: Option<String> = None;
    let mut admin_user = "admin".to_string();
    let mut password_file: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut credentials_file: Option<PathBuf> = None;

    let mut i = 2; // skip argv[0], "init"
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--config" => {
                config_path = PathBuf::from(parse_flag_value(args, i, arg)?);
                i += 2;
            }
            "--domain" => {
                domain = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--cert" => {
                cert_path = Some(PathBuf::from(parse_flag_value(args, i, arg)?));
                i += 2;
            }
            "--key" => {
                key_path = Some(PathBuf::from(parse_flag_value(args, i, arg)?));
                i += 2;
            }
            "--data-dir" => {
                data_dir = PathBuf::from(parse_flag_value(args, i, arg)?);
                i += 2;
            }
            "--xray-bin" => {
                xray_bin = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--xray-config" => {
                xray_config_path = PathBuf::from(parse_flag_value(args, i, arg)?);
                i += 2;
            }
            "--hysteria-bin" => {
                hysteria_bin = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--hysteria-config" => {
                hysteria_config_path = PathBuf::from(parse_flag_value(args, i, arg)?);
                i += 2;
            }
            "--admin-listen" => {
                admin_listen = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--sub-listen" => {
                sub_listen = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--panel-port" => {
                let raw = parse_flag_value(args, i, arg)?;
                panel_port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --panel-port '{}'", raw))?;
                i += 2;
            }
            "--sub-port" => {
                let raw = parse_flag_value(args, i, arg)?;
                sub_port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --sub-port '{}'", raw))?;
                i += 2;
            }
            "--fallback-dest" => {
                fallback_dest = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--region-label" => {
                region_label = Some(parse_flag_value(args, i, arg)?);
                i += 2;
            }
            "--admin-user" => {
                admin_user = parse_flag_value(args, i, arg)?;
                i += 2;
            }
            "--password-file" => {
                password_file = Some(PathBuf::from(parse_flag_value(args, i, arg)?));
                i += 2;
            }
            "--password-stdin" => {
                password_stdin = true;
                i += 1;
            }
            "--credentials-file" => {
                credentials_file = Some(PathBuf::from(parse_flag_value(args, i, arg)?));
                i += 2;
            }
            "--password" | "--admin-password" | "-p" => {
                return Err(
                    "passwords on command line are forbidden; use --password-file or --password-stdin"
                        .to_string(),
                );
            }
            other => {
                return Err(format!("unknown init flag: {}", other));
            }
        }
    }

    let domain_norm = validate_domain_hostname(&domain)?;
    let cert = cert_path
        .unwrap_or_else(|| PathBuf::from(format!("/etc/letsencrypt/live/{}/fullchain.pem", domain_norm)));
    let key = key_path
        .unwrap_or_else(|| PathBuf::from(format!("/etc/letsencrypt/live/{}/privkey.pem", domain_norm)));
    let region = region_label.unwrap_or_else(|| domain_norm.clone());

    if password_file.is_some() && password_stdin {
        return Err("--password-file and --password-stdin cannot be used together".to_string());
    }

    Ok(InitOptions {
        config_path,
        domain: domain_norm,
        cert_path: cert,
        key_path: key,
        data_dir,
        xray_bin,
        xray_config_path,
        hysteria_bin,
        hysteria_config_path,
        admin_listen,
        sub_listen,
        panel_port,
        sub_port,
        fallback_dest,
        region_label: region,
        admin_user,
        password_file,
        password_stdin,
        credentials_file,
    })
}

fn create_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("create dir {} failed: {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {} failed: {}", path.display(), e))?;
    }
    Ok(())
}

fn ensure_not_exists(label: &str, path: &Path) -> Result<(), String> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "refusing to overwrite existing {} at {}",
            label,
            path.display()
        ));
    }
    Ok(())
}

pub async fn run_init_with_password(
    opts: &InitOptions,
    explicit_password: Option<String>,
) -> Result<InitReport, String> {
    let domain = validate_domain_hostname(&opts.domain)?;
    validate_no_control_chars("--config", &opts.config_path.to_string_lossy())?;
    validate_no_control_chars("--cert", &opts.cert_path.to_string_lossy())?;
    validate_no_control_chars("--key", &opts.key_path.to_string_lossy())?;
    validate_no_control_chars("--data-dir", &opts.data_dir.to_string_lossy())?;
    validate_no_control_chars("--xray-bin", &opts.xray_bin)?;
    validate_no_control_chars("--xray-config", &opts.xray_config_path.to_string_lossy())?;
    validate_no_control_chars("--hysteria-bin", &opts.hysteria_bin)?;
    validate_no_control_chars(
        "--hysteria-config",
        &opts.hysteria_config_path.to_string_lossy(),
    )?;
    validate_no_control_chars("--region-label", &opts.region_label)?;
    if opts.region_label.trim().is_empty() || opts.region_label.chars().count() > 80 {
        return Err("--region-label must be 1-80 characters".to_string());
    }

    let admin_user = opts.admin_user.trim();
    if admin_user.is_empty()
        || admin_user.chars().count() > 64
        || admin_user.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("--admin-user must be 1-64 non-whitespace characters".to_string());
    }

    let admin_sa: SocketAddr = opts
        .admin_listen
        .parse()
        .map_err(|_| format!("invalid --admin-listen '{}'", opts.admin_listen))?;
    let sub_sa: SocketAddr = opts
        .sub_listen
        .parse()
        .map_err(|_| format!("invalid --sub-listen '{}'", opts.sub_listen))?;
    let fallback_port = parse_host_port("--fallback-dest", &opts.fallback_dest)?;
    if opts.panel_port == 0 || opts.sub_port == 0 || opts.panel_port == opts.sub_port {
        return Err("panel-port and sub-port must be valid distinct ports (1-65535)".to_string());
    }
    if admin_sa.port() == sub_sa.port()
        || admin_sa.port() == 0
        || sub_sa.port() == 0
        || [80, 443, 3097, 9999, 10085, 18080, 45153].contains(&opts.panel_port)
        || [80, 443, 3097, 9999, 10085, 18080, 45153].contains(&opts.sub_port)
        || opts.panel_port == fallback_port
        || opts.sub_port == fallback_port
        || opts.panel_port == admin_sa.port()
        || opts.panel_port == sub_sa.port()
        || opts.sub_port == admin_sa.port()
        || opts.sub_port == sub_sa.port()
    {
        return Err("configured listener/service ports collide with reserved ports (80, 443, 3097, 9999, 10085, 18080, 45153)".to_string());
    }

    let db_path = opts.data_dir.join("nodepulse.db");
    let auto_creds_path = opts.data_dir.join("admin-credentials.txt");
    let creds_to_write: Option<PathBuf> = if let Some(ref p) = opts.credentials_file {
        validate_no_control_chars("--credentials-file", &p.to_string_lossy())?;
        Some(p.clone())
    } else if explicit_password.is_none() && opts.password_file.is_none() && !opts.password_stdin {
        Some(auto_creds_path)
    } else {
        None
    };

    // Refuse overwriting ANY existing config, DB, core config, or credentials file
    ensure_not_exists("config", &opts.config_path)?;
    ensure_not_exists("database", &db_path)?;
    ensure_not_exists("database WAL", &opts.data_dir.join("nodepulse.db-wal"))?;
    ensure_not_exists("database SHM", &opts.data_dir.join("nodepulse.db-shm"))?;
    ensure_not_exists("xray config", &opts.xray_config_path)?;
    ensure_not_exists("hysteria config", &opts.hysteria_config_path)?;
    if let Some(ref cp) = creds_to_write {
        ensure_not_exists("credentials file", cp)?;
    }

    // Resolve password securely (never from CLI argv)
    let (password, password_source) = if let Some(pw) = explicit_password {
        (validate_password(&pw)?, "stdin".to_string())
    } else if let Some(ref pw_file) = opts.password_file {
        (read_private_password_file(pw_file)?, "file".to_string())
    } else if opts.password_stdin {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read password from stdin: {}", e))?;
        (validate_password(&buf)?, "stdin".to_string())
    } else {
        (generate_random_password(24), "generated".to_string())
    };

    // Verify supplied TLS certificate and private key match & are valid PEM
    verify_tls_cert_and_key(
        &opts.cert_path.to_string_lossy(),
        &opts.key_path.to_string_lossy(),
    )
    .map_err(|e| e.message)?;

    // Generate REALITY keypair from specified xray binary
    let (reality_priv, reality_pub) = generate_reality_keypair(&opts.xray_bin)?;
    let short_id = random_hex(4);
    let hy2_stats_secret = random_alnum_chars(24, false);

    // Random hidden admin path & subscription prefixes
    let admin_base_path = format!("/np-{}", random_alnum_chars(12, true));
    let raw_prefix = format!("/{}/", random_alnum_chars(16, true));
    let mut clash_prefix = format!("/{}/", random_alnum_chars(16, true));
    while clash_prefix == raw_prefix {
        clash_prefix = format!("/{}/", random_alnum_chars(16, true));
    }

    // Create private directories (0700)
    create_private_dir(&opts.data_dir)?;
    let analytics_dir = opts.data_dir.join("access-analytics");
    let spool_dir = analytics_dir.join("spool");
    let geo_dir = opts.data_dir.join("access-geo");
    let backups_dir = opts.data_dir.join("backups");
    create_private_dir(&analytics_dir)?;
    create_private_dir(&spool_dir)?;
    create_private_dir(&geo_dir)?;
    create_private_dir(&backups_dir)?;
    if let Some(parent) = opts.config_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_dir(parent)?;
    }
    if let Some(parent) = opts.xray_config_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create xray config dir {} failed: {}", parent.display(), e))?;
    }

    let mut cfg = AppConfig::default();
    cfg.data_dir = opts.data_dir.to_string_lossy().into_owned();
    cfg.db_path = db_path.to_string_lossy().into_owned();
    cfg.sub_listen = opts.sub_listen.clone();
    cfg.admin_listen = opts.admin_listen.clone();
    cfg.admin_base_path = admin_base_path.clone();
    cfg.xray_bin = opts.xray_bin.clone();
    cfg.xray_config_path = opts.xray_config_path.to_string_lossy().into_owned();
    cfg.hysteria_bin = opts.hysteria_bin.clone();
    cfg.hysteria_config_path = opts.hysteria_config_path.to_string_lossy().into_owned();
    cfg.cert_fullchain_path = opts.cert_path.to_string_lossy().into_owned();
    cfg.cert_privkey_path = opts.key_path.to_string_lossy().into_owned();
    cfg.public_host = domain.clone();
    cfg.public_sub_port = opts.sub_port;
    cfg.region_label = opts.region_label.clone();
    cfg.raw_prefix = raw_prefix.clone();
    cfg.clash_prefix = clash_prefix.clone();
    cfg.dry_run = false;
    if !cfg.protected_ports.contains(&opts.panel_port) {
        cfg.protected_ports.push(opts.panel_port);
    }
    if !cfg.protected_ports.contains(&fallback_port) {
        cfg.protected_ports.push(fallback_port);
    }
    cfg.protected_ports.sort_unstable();
    cfg.protected_ports.dedup();

    // Cleanup newly created artifacts if initialization fails partway
    let rollback_init = |created_cfg: bool, created_db: bool, created_xray: bool, created_creds: bool| {
        if created_cfg {
            let _ = fs::remove_file(&opts.config_path);
        }
        if created_db {
            let _ = fs::remove_file(&db_path);
            let _ = fs::remove_file(opts.data_dir.join("nodepulse.db-wal"));
            let _ = fs::remove_file(opts.data_dir.join("nodepulse.db-shm"));
        }
        if created_xray {
            let _ = fs::remove_file(&opts.xray_config_path);
        }
        if created_creds {
            if let Some(ref cp) = creds_to_write {
                let _ = fs::remove_file(cp);
            }
        }
    };

    cfg.save(&opts.config_path)?;
    let db = match Database::open(&cfg.db_path) {
        Ok(d) => d,
        Err(e) => {
            rollback_init(true, true, false, false);
            return Err(format!("open database failed: {}", e));
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
    }

    let setup_res: Result<(), String> = (|| {
        let pass_hash = hash_password(&password)?;
        db.set_setting("admin_username", admin_user)?;
        db.set_setting("admin_password_hash", &pass_hash)?;
        db.set_setting("region_label", &cfg.region_label)?;

        let vless_ib = Inbound {
            id: 0,
            tag: "in-443-tcp".to_string(),
            remark: "VLESS-REALITY".to_string(),
            protocol: "vless-reality".to_string(),
            listen: "0.0.0.0".to_string(),
            port: 443,
            enabled: true,
            settings_json: json!({
                "dest": opts.fallback_dest,
                "xver": 0,
                "server_name": domain,
                "private_key": reality_priv,
                "public_key": reality_pub,
                "short_ids": [short_id],
                "fingerprint": "chrome",
                "min_client_ver": "1.8.2"
            })
            .to_string(),
            total_up: 0,
            total_down: 0,
            version: 1,
        };
        db.create_inbound(&vless_ib).map_err(|e| format!("{:?}", e))?;

        let hy2_ib = Inbound {
            id: 0,
            tag: "in-443-udp".to_string(),
            remark: "Hysteria2".to_string(),
            protocol: "hysteria2".to_string(),
            listen: "0.0.0.0".to_string(),
            port: 443,
            enabled: true,
            settings_json: json!({
                "server_name": domain,
                "cert_path": cfg.cert_fullchain_path,
                "key_path": cfg.cert_privkey_path,
                "masquerade_url": format!("https://{}", opts.fallback_dest),
                "stats_secret": hy2_stats_secret,
                "congestion_control": "auto"
            })
            .to_string(),
            total_up: 0,
            total_down: 0,
            version: 1,
        };
        db.create_inbound(&hy2_ib).map_err(|e| format!("{:?}", e))?;

        // Enable access analytics marker
        write_private_file_atomic(&analytics_dir.join("enabled"), b"1\n")?;

        let _ = db.append_audit_log(
            "cli:init",
            "system_init",
            "system",
            &domain,
            "ok",
            "init",
            0,
            &json!({"public_host": domain, "panel_port": opts.panel_port, "sub_port": opts.sub_port}).to_string(),
        );
        Ok(())
    })();

    if let Err(e) = setup_res {
        drop(db);
        rollback_init(true, true, false, false);
        return Err(e);
    }

    // Render and validate initial Xray config with zero clients; HY2 remains absent/stopped
    let coordinator = ApplyCoordinator::default();
    let req_id = format!("init-{}", Uuid::new_v4().simple());
    let outcome = coordinator
        .apply_from_db(&cfg, &db, "cli:init", &req_id, false, true)
        .await;
    if !outcome.ok {
        drop(db);
        rollback_init(true, true, true, false);
        return Err(format!(
            "initial core config validation/apply failed: {}",
            outcome.error.unwrap_or(outcome.message)
        ));
    }

    let creds_out_str = if let Some(ref cp) = creds_to_write {
        let panel_url = format!("https://{}:{}{}/", domain, opts.panel_port, admin_base_path);
        let body = format!(
            "Panel URL: {}\nAdmin Username: {}\nAdmin Password: {}\nDomain: {}\nConfig Path: {}\nData Dir: {}\n",
            panel_url,
            admin_user,
            password,
            domain,
            opts.config_path.display(),
            opts.data_dir.display()
        );
        if let Err(e) = write_private_file_atomic(cp, body.as_bytes()) {
            drop(db);
            rollback_init(true, true, true, true);
            return Err(format!("write credentials file failed: {}", e));
        }
        Some(cp.to_string_lossy().into_owned())
    } else {
        None
    };

    // Write sanitized summary report (never contains plaintext secret, private_key, or stats_secret)
    let _ = Utc::now().timestamp();
    Ok(InitReport {
        ok: true,
        config_path: opts.config_path.to_string_lossy().into_owned(),
        data_dir: cfg.data_dir,
        db_path: cfg.db_path,
        public_host: cfg.public_host,
        region_label: cfg.region_label,
        admin_username: admin_user.to_string(),
        admin_base_path,
        raw_prefix,
        clash_prefix,
        panel_port: opts.panel_port,
        sub_port: opts.sub_port,
        cert_fullchain_path: cfg.cert_fullchain_path,
        cert_privkey_path: cfg.cert_privkey_path,
        xray_config_path: cfg.xray_config_path,
        hysteria_config_path: cfg.hysteria_config_path,
        hysteria_enabled: true,
        hysteria_running: false,
        users_count: 0,
        clients_count: 0,
        inbounds: vec![
            InitInboundSummary {
                tag: "in-443-tcp".to_string(),
                protocol: "vless-reality".to_string(),
                port: 443,
                public_key: Some(reality_pub),
                short_ids: Some(vec![short_id]),
            },
            InitInboundSummary {
                tag: "in-443-udp".to_string(),
                protocol: "hysteria2".to_string(),
                port: 443,
                public_key: None,
                short_ids: None,
            },
        ],
        access_analytics_enabled: true,
        password_source,
        credentials_file: creds_out_str,
    })
}

pub fn write_private_bytes_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create {} failed: {}", path.display(), e))?;
    f.write_all(content)
        .map_err(|e| format!("write {} failed: {}", path.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("sync {} failed: {}", path.display(), e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("np-init-test-{}-{}", label, Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn create_test_cert(dir: &Path, domain: &str) -> (PathBuf, PathBuf) {
        let cert = dir.join("fullchain.pem");
        let key = dir.join("privkey.pem");
        let out = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "30",
                "-subj",
                &format!("/CN={}", domain),
                "-addext",
                &format!("subjectAltName=DNS:{}", domain),
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
            ])
            .output()
            .expect("openssl must be available for init tests");
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        (cert, key)
    }

    #[cfg(unix)]
    fn create_mock_xray(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("mock-xray");
        let script = r#"#!/usr/bin/env sh
if [ "$1" = "x25519" ]; then
  echo "PrivateKey: TEST_PRIV_KEY_ABCDEF123456"
  echo "Password (PublicKey): TEST_PUB_KEY_ABCDEF123456"
  exit 0
fi
if [ "$1" = "run" ] && [ "$2" = "-test" ]; then
  exit 0
fi
exit 1
"#;
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[test]
    fn test_domain_validation_rejects_unsafe_inputs() {
        assert!(validate_domain_hostname("node.example.com").is_ok());
        assert!(validate_domain_hostname("Sub1.Example-Host.org").is_ok());

        for bad in [
            "",
            "localhost",
            "127.0.0.1",
            "203.0.113.10",
            "::1",
            "https://node.example.com",
            "bad domain.example.com",
            "evil.example.com;rm -rf /",
            "bad\n.example.com",
            "-leading.example.com",
            "trailing-.example.com",
            ".dot.example.com",
            "node.123",
        ] {
            assert!(
                validate_domain_hostname(bad).is_err(),
                "expected bad domain '{}' to be rejected",
                bad
            );
        }
    }

    #[test]
    fn test_cli_password_rejected_on_argv() {
        let args = vec![
            "nodepulse".to_string(),
            "init".to_string(),
            "--domain".to_string(),
            "node.example.com".to_string(),
            "--password".to_string(),
            "SuperSecret12345".to_string(),
        ];
        assert!(parse_init_args(&args).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_init_empty_db_reinit_refused_and_no_secret_in_config_or_report() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_temp_dir("fresh");
        let (cert, key) = create_test_cert(&dir, "node.example.com");
        let xray_bin = create_mock_xray(&dir);

        let pw_file = dir.join("admin.pw");
        let secret_pw = "MyStrongInitPassword!2026";
        fs::write(&pw_file, format!("{}\n", secret_pw)).unwrap();
        // Overly permissive mode must be rejected first
        fs::set_permissions(&pw_file, fs::Permissions::from_mode(0o644)).unwrap();

        let opts = InitOptions {
            config_path: dir.join("etc/config.json"),
            domain: "node.example.com".to_string(),
            cert_path: cert,
            key_path: key,
            data_dir: dir.join("data"),
            xray_bin: xray_bin.to_string_lossy().into_owned(),
            xray_config_path: dir.join("xray/config.json"),
            hysteria_bin: "/usr/local/bin/hysteria".to_string(),
            hysteria_config_path: dir.join("hy2/config.yaml"),
            admin_listen: "127.0.0.1:28080".to_string(),
            sub_listen: "127.0.0.1:23097".to_string(),
            panel_port: 8443,
            sub_port: 2096,
            fallback_dest: "127.0.0.1:45153".to_string(),
            region_label: "Test · node.example.com".to_string(),
            admin_user: "admin".to_string(),
            password_file: Some(pw_file.clone()),
            password_stdin: false,
            credentials_file: None,
        };
        assert!(run_init_with_password(&opts, None).await.is_err());

        // Fix password file permissions to 0600 -> init succeeds
        fs::set_permissions(&pw_file, fs::Permissions::from_mode(0o600)).unwrap();
        let report = run_init_with_password(&opts, None).await.unwrap();
        assert!(report.ok);
        assert_eq!(report.users_count, 0);
        assert_eq!(report.clients_count, 0);
        assert!(!report.hysteria_running);
        assert!(report.access_analytics_enabled);
        assert!(report.admin_base_path.starts_with("/np-"));
        assert!(opts.data_dir.join("access-analytics/enabled").is_file());
        assert!(!opts.hysteria_config_path.exists());
        assert!(opts.xray_config_path.is_file());

        // Password and private secrets must be completely absent from config.json and JSON report
        let cfg_raw = fs::read_to_string(&opts.config_path).unwrap();
        let report_raw = serde_json::to_string_pretty(&report).unwrap();
        for needle in [secret_pw, "TEST_PRIV_KEY_ABCDEF123456"] {
            assert!(!cfg_raw.contains(needle));
            assert!(!report_raw.contains(needle));
        }

        // Xray config has zero geoip:private and zero clients
        let xray_raw = fs::read_to_string(&opts.xray_config_path).unwrap();
        assert!(!xray_raw.contains("geoip:private"));
        assert!(xray_raw.contains("169.254.0.0/16"));

        // DB has 0 users, 0 clients, 0 traffic samples, 2 inbounds, valid password hash
        let db = Database::open(&report.db_path).unwrap();
        assert_eq!(db.list_users().unwrap().len(), 0);
        assert_eq!(db.list_clients(true).unwrap().len(), 0);
        assert_eq!(db.list_inbounds().unwrap().len(), 2);
        assert_eq!(db.list_traffic_samples(0).unwrap().len(), 0);
        let stored_hash = db.get_setting("admin_password_hash").unwrap().unwrap();
        assert!(crate::auth::verify_password(secret_pw, &stored_hash));

        // Re-init must be refused cleanly without overwriting
        assert!(run_init_with_password(&opts, None).await.is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
