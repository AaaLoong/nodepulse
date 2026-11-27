use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;
use urlencoding::encode;

use crate::cores::is_public_routable_ip;
use crate::db::{Client, Inbound, User};

const PROXYLITE_RAW: &str = include_str!("../assets/ProxyLite-blackmatrix7.list");
const EXPECTED_SHA256_PREFIX: &str = "c82fb568f2a21583";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub kind: String,
    pub value: String,
    pub action: String,
    #[serde(default)]
    pub no_resolve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub kind: String,
    pub value: String,
    pub action: String,
    #[serde(default)]
    pub no_resolve: bool,
    /// "before_direct" | "before_proxy" | "before_geoip"
    #[serde(default = "default_rule_pos")]
    pub position: String,
}

fn default_rule_pos() -> String {
    "before_direct".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsTemplateConfig {
    pub enable: bool,
    pub ipv6: bool,
    pub enhanced_mode: String,
    pub fake_ip_range: String,
    pub fake_ip_filter: Vec<String>,
    pub default_nameserver: Vec<String>,
    pub proxy_server_nameserver: Vec<String>,
    pub direct_nameserver: Vec<String>,
    pub nameserver: Vec<String>,
}

impl Default for DnsTemplateConfig {
    fn default() -> Self {
        Self {
            enable: true,
            ipv6: false,
            enhanced_mode: "fake-ip".to_string(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_filter: vec!["+.lan".to_string(), "+.local".to_string()],
            default_nameserver: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
            proxy_server_nameserver: vec![
                "https://223.5.5.5/dns-query#DIRECT".to_string(),
                "https://119.29.29.29/dns-query#DIRECT".to_string(),
            ],
            direct_nameserver: vec![
                "https://223.5.5.5/dns-query#DIRECT".to_string(),
                "https://119.29.29.29/dns-query#DIRECT".to_string(),
            ],
            nameserver: vec![
                "https://1.1.1.1/dns-query#PROXY".to_string(),
                "https://8.8.8.8/dns-query#PROXY".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingTemplateConfig {
    pub private_cidrs: Vec<String>,
    pub apple_direct: Vec<String>,
    pub china_direct: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default = "default_true")]
    pub include_proxylite: bool,
    #[serde(default = "default_true")]
    pub geoip_cn_direct: bool,
    #[serde(default = "default_final_action")]
    pub final_action: String,
    #[serde(default)]
    pub dns: DnsTemplateConfig,
}

fn default_true() -> bool {
    true
}

fn default_final_action() -> String {
    "PROXY".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateValidationReport {
    pub valid: bool,
    pub rule_count: usize,
    pub checksum: String,
    pub warnings: Vec<String>,
    pub unsupported_by_platform: HashMap<String, Vec<String>>,
}

const PRIVATE_RULES: &[(&str, &str)] = &[
    ("IP-CIDR", "127.0.0.0/8"),
    ("IP-CIDR", "10.0.0.0/8"),
    ("IP-CIDR", "172.16.0.0/12"),
    ("IP-CIDR", "192.168.0.0/16"),
    ("IP-CIDR", "169.254.0.0/16"),
    ("IP-CIDR", "100.64.0.0/10"),
    ("IP-CIDR6", "::1/128"),
    ("IP-CIDR6", "fc00::/7"),
    ("IP-CIDR6", "fe80::/10"),
];

const APPLE_DIRECT: &[&str] = &[
    "apple.com",
    "apple.com.cn",
    "icloud.com",
    "icloud.com.cn",
    "mzstatic.com",
    "aaplimg.com",
    "apple-dns.net",
    "cdn-apple.com",
    "itunes.com",
];

const CHINA_DIRECT: &[&str] = &[
    "cn",
    "baidu.com",
    "qq.com",
    "weixin.com",
    "wechat.com",
    "taobao.com",
    "tmall.com",
    "jd.com",
    "alipay.com",
    "bilibili.com",
    "douyin.com",
    "bytedance.com",
    "163.com",
    "126.com",
    "zhihu.com",
    "pinduoduo.com",
    "deepseek.com",
    "kimi.com",
    "moonshot.cn",
    "qwen.ai",
    "doubao.com",
    "bigmodel.cn",
    "xiaohongshu.com",
    "12306.cn",
    "mi.com",
    "huawei.com",
];

impl Default for RoutingTemplateConfig {
    fn default() -> Self {
        Self {
            private_cidrs: PRIVATE_RULES.iter().map(|(_, v)| (*v).to_string()).collect(),
            apple_direct: APPLE_DIRECT.iter().map(|d| (*d).to_string()).collect(),
            china_direct: CHINA_DIRECT.iter().map(|d| (*d).to_string()).collect(),
            custom_rules: Vec::new(),
            include_proxylite: true,
            geoip_cn_direct: true,
            final_action: "PROXY".to_string(),
            dns: DnsTemplateConfig::default(),
        }
    }
}

fn proxylite_rules() -> &'static [Rule] {
    static PL: OnceLock<Vec<Rule>> = OnceLock::new();
    PL.get_or_init(|| {
        let mut hasher = Sha256::new();
        hasher.update(PROXYLITE_RAW.as_bytes());
        let digest = hex::encode(hasher.finalize());
        assert!(
            digest.starts_with(EXPECTED_SHA256_PREFIX),
            "ProxyLite snapshot hash mismatch: {}",
            digest
        );
        let mut out = Vec::with_capacity(900);
        for raw_line in PROXYLITE_RAW.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split(',');
            let Some(kind) = parts.next() else { continue };
            let Some(val) = parts.next() else { continue };
            if kind != "DOMAIN" && kind != "DOMAIN-SUFFIX" {
                continue;
            }
            if val.is_empty() || val.contains('\r') || val.contains('\n') || val.contains(',') {
                continue;
            }
            out.push(Rule {
                kind: kind.to_string(),
                value: val.to_string(),
                action: "PROXY".to_string(),
                no_resolve: false,
            });
        }
        out
    })
}

pub fn all_rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        compile_routing_template(&RoutingTemplateConfig::default())
            .expect("default routing template must compile")
            .0
    })
}

pub fn compile_routing_template(
    tpl: &RoutingTemplateConfig,
) -> Result<(Vec<Rule>, TemplateValidationReport), String> {
    let final_act = tpl.final_action.trim().to_uppercase();
    if !matches!(final_act.as_str(), "PROXY" | "DIRECT" | "REJECT") {
        return Err("final_action 必须为 PROXY、DIRECT 或 REJECT".to_string());
    }
    if tpl.dns.default_nameserver.is_empty() || tpl.dns.nameserver.is_empty() {
        return Err("DNS default_nameserver 与 nameserver 不能为空".to_string());
    }

    let mut list = Vec::with_capacity(1024);
    let mut warnings = Vec::new();
    let mut unsupported_by_platform: HashMap<String, Vec<String>> = HashMap::new();

    let push_custom = |pos: &str,
                       list: &mut Vec<Rule>,
                       unsupported: &mut HashMap<String, Vec<String>>|
     -> Result<(), String> {
        for cr in &tpl.custom_rules {
            if cr.position != pos {
                continue;
            }
            let kind = cr.kind.trim().to_uppercase();
            let val = cr.value.trim();
            let act = cr.action.trim().to_uppercase();
            if !matches!(
                kind.as_str(),
                "DOMAIN"
                    | "DOMAIN-SUFFIX"
                    | "DOMAIN-KEYWORD"
                    | "IP-CIDR"
                    | "IP-CIDR6"
                    | "GEOIP"
                    | "PROCESS-NAME"
                    | "DST-PORT"
            ) {
                return Err(format!("不支持的自定义规则类型: {}", kind));
            }
            if val.is_empty() || val.contains('\r') || val.contains('\n') || val.contains(',') {
                return Err(format!("自定义规则值无效: '{}'", val));
            }
            if !matches!(act.as_str(), "PROXY" | "DIRECT" | "REJECT") {
                return Err(format!("自定义规则动作无效: '{}'", act));
            }
            if kind == "PROCESS-NAME" || kind == "DST-PORT" {
                unsupported
                    .entry("quantumultx".to_string())
                    .or_default()
                    .push(format!("{},{},{}", kind, val, act));
            }
            list.push(Rule {
                kind,
                value: val.to_string(),
                action: act,
                no_resolve: cr.no_resolve,
            });
        }
        Ok(())
    };

    // 1. Private / LAN CIDRs (DIRECT, no-resolve)
    for cidr in &tpl.private_cidrs {
        let c = cidr.trim();
        if c.is_empty() || !c.contains('/') || c.contains(',') || c.contains('\n') {
            return Err(format!("无效的局域网 CIDR: '{}'", c));
        }
        let kind = if c.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
        list.push(Rule {
            kind: kind.to_string(),
            value: c.to_string(),
            action: "DIRECT".to_string(),
            no_resolve: true,
        });
    }

    push_custom("before_direct", &mut list, &mut unsupported_by_platform)?;

    // 2. Apple Direct
    for d in &tpl.apple_direct {
        let dom = d.trim();
        if dom.is_empty() || dom.contains(',') || dom.contains('\n') || dom.contains(' ') {
            return Err(format!("无效的 Apple 直连域名: '{}'", dom));
        }
        list.push(Rule {
            kind: "DOMAIN-SUFFIX".to_string(),
            value: dom.to_string(),
            action: "DIRECT".to_string(),
            no_resolve: false,
        });
    }

    // 3. China Direct
    for d in &tpl.china_direct {
        let dom = d.trim();
        if dom.is_empty() || dom.contains(',') || dom.contains('\n') || dom.contains(' ') {
            return Err(format!("无效的国内直连域名: '{}'", dom));
        }
        list.push(Rule {
            kind: "DOMAIN-SUFFIX".to_string(),
            value: dom.to_string(),
            action: "DIRECT".to_string(),
            no_resolve: false,
        });
    }

    push_custom("before_proxy", &mut list, &mut unsupported_by_platform)?;

    // 4. ProxyLite curated proxy list
    if tpl.include_proxylite {
        list.extend_from_slice(proxylite_rules());
    }

    push_custom("before_geoip", &mut list, &mut unsupported_by_platform)?;

    // 5. GEOIP CN Direct
    if tpl.geoip_cn_direct {
        list.push(Rule {
            kind: "GEOIP".to_string(),
            value: "CN".to_string(),
            action: "DIRECT".to_string(),
            no_resolve: false,
        });
    }

    // 6. Final MATCH fallback
    list.push(Rule {
        kind: "MATCH".to_string(),
        value: String::new(),
        action: final_act,
        no_resolve: false,
    });

    if tpl.apple_direct.is_empty() {
        warnings.push("Apple 直连列表为空，可能影响 iCloud / App Store 直连体验".to_string());
    }
    if !tpl.geoip_cn_direct && tpl.china_direct.is_empty() {
        warnings.push("国内直连与 GEOIP,CN 均未启用，所有国内流量将按兜底策略处理".to_string());
    }

    let raw_json = serde_json::to_string(tpl).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(raw_json.as_bytes());
    let checksum = hex::encode(hasher.finalize());

    let report = TemplateValidationReport {
        valid: true,
        rule_count: list.len(),
        checksum,
        warnings,
        unsupported_by_platform,
    };
    Ok((list, report))
}

pub fn mihomo_rule(rule: &Rule) -> String {
    if rule.kind == "MATCH" {
        return format!("MATCH,{}", rule.action);
    }
    if rule.no_resolve {
        format!("{},{},{},no-resolve", rule.kind, rule.value, rule.action)
    } else {
        format!("{},{},{}", rule.kind, rule.value, rule.action)
    }
}

pub fn quantumult_rule(rule: &Rule) -> Option<String> {
    let kind = match rule.kind.as_str() {
        "DOMAIN" => "host",
        "DOMAIN-SUFFIX" => "host-suffix",
        "DOMAIN-KEYWORD" => "host-keyword",
        "IP-CIDR" => "ip-cidr",
        "IP-CIDR6" => "ip6-cidr",
        "GEOIP" => "geoip",
        "MATCH" => "final",
        _ => return None,
    };
    let action = match rule.action.as_str() {
        "DIRECT" => "direct",
        "REJECT" => "reject",
        _ => "PROXY",
    };
    if rule.kind == "MATCH" {
        return Some(format!("final, {}", action));
    }
    if rule.no_resolve {
        Some(format!("{}, {}, {}, no-resolve", kind, rule.value, action))
    } else {
        Some(format!("{}, {}, {}", kind, rule.value, action))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Mihomo,
    Shadowrocket,
    QuantumultX,
    Raw,
}

pub fn detect_platform(user_agent: &str, format_param: Option<&str>, is_clash_prefix: bool) -> Platform {
    if is_clash_prefix {
        return Platform::Mihomo;
    }
    if let Some(f) = format_param {
        match f.to_lowercase().as_str() {
            "mihomo" | "clash" => return Platform::Mihomo,
            "shadowrocket" => return Platform::Shadowrocket,
            "quantumultx" | "qx" => return Platform::QuantumultX,
            "raw" => return Platform::Raw,
            _ => {}
        }
    }
    let ua = user_agent.to_lowercase();
    if ua.contains("quantumult") || ua.contains("quanx") {
        return Platform::QuantumultX;
    }
    if ua.contains("shadowrocket") {
        return Platform::Shadowrocket;
    }
    if ua.contains("nextin")
        || ua.contains("mihomo")
        || ua.contains("clash")
        || ua.contains("sparkle")
        || ua.contains("flclash")
    {
        return Platform::Mihomo;
    }
    Platform::Raw
}

#[derive(Debug, Clone)]
pub struct GeneratedNode {
    pub client_id: i64,
    pub inbound_id: i64,
    pub protocol: String, // "vless-reality" | "hysteria2"
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid_or_pass: String,
    pub flow: String,
    pub sni: String,
    pub pbk: String,
    pub sid: String,
    pub fingerprint: String,
    pub uri: String,
}

/// Build proxy nodes for an explicit list of independent clients and their per-client inbound grants (B13.7/8).
/// - Nodes are uniquely identified by `(client_id, inbound_id, protocol)` and NEVER collapsed across clients.
/// - Migrated default clients preserve legacy stable node names when only one client per protocol is present;
///   additional clients include their client label so multi-client subscriptions never collide.
pub fn build_nodes_for_clients(
    clients: &[Client],
    client_grants: &HashMap<i64, Vec<i64>>,
    inbounds: &[Inbound],
    public_host: &str,
) -> Vec<GeneratedNode> {
    let enabled_inbounds: Vec<&Inbound> = inbounds.iter().filter(|ib| ib.enabled).collect();
    let mut remark_counts: HashMap<&str, usize> = HashMap::new();
    for ib in &enabled_inbounds {
        *remark_counts.entry(ib.remark.as_str()).or_insert(0) += 1;
    }

    // Count how many clients share each protocol in this subscription scope
    let mut proto_client_counts: HashMap<&str, usize> = HashMap::new();
    for c in clients {
        *proto_client_counts.entry(c.protocol.as_str()).or_insert(0) += 1;
    }

    let mut used_names: HashMap<String, usize> = HashMap::new();
    let mut nodes = Vec::new();

    for c in clients {
        let allowed = client_grants.get(&c.id).map(Vec::as_slice).unwrap_or(&[]);
        if allowed.is_empty() {
            continue;
        }
        let multi_for_proto = proto_client_counts.get(c.protocol.as_str()).copied().unwrap_or(0) > 1;
        for ib in &enabled_inbounds {
            if ib.protocol != c.protocol || !allowed.contains(&ib.id) {
                continue;
            }
            let settings: serde_json::Value =
                serde_json::from_str(&ib.settings_json).unwrap_or(serde_json::json!({}));
            let ib_base = if ib.remark.trim().is_empty() {
                ib.tag.clone()
            } else if remark_counts.get(ib.remark.as_str()).copied().unwrap_or(0) > 1 {
                format!("{} ({})", ib.remark.trim(), ib.tag)
            } else {
                ib.remark.trim().to_string()
            };

            let raw_name = if multi_for_proto && !c.is_default {
                format!("{} · {}", ib_base, c.name.trim())
            } else if multi_for_proto {
                // Keep migrated default client's legacy name if unused, else qualify
                if !used_names.contains_key(&ib_base) {
                    ib_base
                } else {
                    format!("{} · {}", ib_base, c.name.trim())
                }
            } else {
                ib_base
            };

            let cnt = used_names.entry(raw_name.clone()).or_insert(0);
            *cnt += 1;
            let final_name = if *cnt == 1 {
                raw_name
            } else {
                format!("{} #{}", raw_name, c.id)
            };

            if ib.protocol == "vless-reality" && !c.vless_uuid.trim().is_empty() {
                let sni = settings
                    .get("server_name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(public_host)
                    .to_string();
                let pbk = settings
                    .get("public_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let sid = settings
                    .get("short_ids")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let fp = settings
                    .get("fingerprint")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("chrome")
                    .to_string();

                let mut params = vec![
                    ("type", "tcp".to_string()),
                    ("encryption", "none".to_string()),
                    ("security", "reality".to_string()),
                    ("pbk", pbk.clone()),
                    ("fp", fp.clone()),
                    ("sni", sni.clone()),
                    ("sid", sid.clone()),
                    ("spx", "/".to_string()),
                ];
                if !c.vless_flow.is_empty() {
                    params.push(("flow", c.vless_flow.clone()));
                }
                let query = params
                    .iter()
                    .map(|(k, v)| format!("{}={}", k, encode(v)))
                    .collect::<Vec<_>>()
                    .join("&");
                let uri = format!(
                    "vless://{}@{}:{}?{}#{}",
                    c.vless_uuid,
                    public_host,
                    ib.port,
                    query,
                    encode(&final_name)
                );
                nodes.push(GeneratedNode {
                    client_id: c.id,
                    inbound_id: ib.id,
                    protocol: "vless-reality".to_string(),
                    name: final_name,
                    server: public_host.to_string(),
                    port: ib.port,
                    uuid_or_pass: c.vless_uuid.clone(),
                    flow: c.vless_flow.clone(),
                    sni,
                    pbk,
                    sid,
                    fingerprint: fp,
                    uri,
                });
            } else if ib.protocol == "hysteria2" && !c.hy2_password.trim().is_empty() {
                let sni = settings
                    .get("server_name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(public_host)
                    .to_string();
                let auth_str = format!("{}:{}", c.core_identity, c.hy2_password);
                let uri = format!(
                    "hysteria2://{}@{}:{}?sni={}#{}",
                    encode(&auth_str),
                    public_host,
                    ib.port,
                    encode(&sni),
                    encode(&final_name)
                );
                nodes.push(GeneratedNode {
                    client_id: c.id,
                    inbound_id: ib.id,
                    protocol: "hysteria2".to_string(),
                    name: final_name,
                    server: public_host.to_string(),
                    port: ib.port,
                    uuid_or_pass: auth_str,
                    flow: String::new(),
                    sni,
                    pbk: String::new(),
                    sid: String::new(),
                    fingerprint: String::new(),
                    uri,
                });
            }
        }
    }
    nodes
}

pub fn subscription_userinfo_header_for_client(user: &User, client: Option<&Client>) -> String {
    let eff_expire = match client {
        Some(c) => c.effective_expire_at(user),
        None => user.expire_at,
    };
    format!(
        "upload={}; download={}; total={}; expire={}",
        user.up_bytes.max(0),
        user.down_bytes.max(0),
        user.quota_bytes.max(0),
        eff_expire.max(0)
    )
}

/// Prepend explicit `DIRECT` bypass rules for proxy server hosts/public IPs so accessing the
/// node's own web admin / subscription endpoints while Clash/client proxy is active never hairpins
/// through the proxy tunnel (where SEC-01 intentionally blocks server management ports).
fn prepend_server_direct_rules(
    nodes: &[GeneratedNode],
    extra_direct_targets: &[String],
    compiled_rules: Vec<Rule>,
) -> Vec<Rule> {
    let mut existing: HashSet<(String, String)> = compiled_rules
        .iter()
        .map(|r| (r.kind.to_ascii_uppercase(), r.value.to_ascii_lowercase()))
        .collect();
    let mut prefix = Vec::new();

    for raw in nodes
        .iter()
        .map(|n| n.server.as_str())
        .chain(extra_direct_targets.iter().map(String::as_str))
    {
        let target = raw.trim();
        if target.is_empty()
            || target.contains(',')
            || target.contains('\r')
            || target.contains('\n')
            || target.chars().any(char::is_whitespace)
        {
            continue;
        }
        let rule = if let Ok(ip) = target.parse::<IpAddr>() {
            if !is_public_routable_ip(ip) {
                continue;
            }
            match ip {
                IpAddr::V4(v4) => Rule {
                    kind: "IP-CIDR".to_string(),
                    value: format!("{}/32", v4),
                    action: "DIRECT".to_string(),
                    no_resolve: true,
                },
                IpAddr::V6(v6) => Rule {
                    kind: "IP-CIDR6".to_string(),
                    value: format!("{}/128", v6),
                    action: "DIRECT".to_string(),
                    no_resolve: true,
                },
            }
        } else {
            Rule {
                kind: "DOMAIN".to_string(),
                value: target.to_string(),
                action: "DIRECT".to_string(),
                no_resolve: false,
            }
        };
        let key = (rule.kind.clone(), rule.value.to_ascii_lowercase());
        if existing.insert(key) {
            prefix.push(rule);
        }
    }

    prefix.extend(compiled_rules);
    prefix
}

#[allow(dead_code)]
pub fn render_nodes_subscription(
    platform: Platform,
    nodes: &[GeneratedNode],
    include_direct_in_proxy_group: bool,
    template: Option<&RoutingTemplateConfig>,
) -> Result<(String, &'static str), String> {
    render_nodes_subscription_with_direct_hosts(
        platform,
        nodes,
        include_direct_in_proxy_group,
        template,
        &[],
    )
}

pub fn render_nodes_subscription_with_direct_hosts(
    platform: Platform,
    nodes: &[GeneratedNode],
    include_direct_in_proxy_group: bool,
    template: Option<&RoutingTemplateConfig>,
    extra_direct_targets: &[String],
) -> Result<(String, &'static str), String> {
    if nodes.is_empty() {
        return Err("no active authorized nodes available".to_string());
    }

    let default_tpl;
    let (base_rules, dns_cfg): (Vec<Rule>, &DnsTemplateConfig) = if let Some(tpl) = template {
        let (r, _) = compile_routing_template(tpl)?;
        (r, &tpl.dns)
    } else {
        default_tpl = RoutingTemplateConfig::default();
        (all_rules().to_vec(), &default_tpl.dns)
    };
    let compiled_rules = prepend_server_direct_rules(nodes, extra_direct_targets, base_rules);

    match platform {
        Platform::Raw => {
            let joined = nodes
                .iter()
                .map(|n| n.uri.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let b64 = base64::engine::general_purpose::STANDARD.encode(joined.as_bytes());
            Ok((b64, "nodes.txt"))
        }
        Platform::Mihomo | Platform::Shadowrocket => {
            let proxies: Vec<Value> = nodes.iter().map(node_to_clash_map).collect();
            let node_names: Vec<Value> = nodes.iter().map(|n| s(&n.name)).collect();

            let mut proxy_group_list = node_names.clone();
            if include_direct_in_proxy_group {
                proxy_group_list.push(s("DIRECT"));
            }
            let mut proxy_group = Mapping::new();
            proxy_group.insert(s("name"), s("PROXY"));
            proxy_group.insert(s("type"), s("select"));
            proxy_group.insert(s("proxies"), Value::Sequence(proxy_group_list));

            let mut global_list = node_names;
            global_list.push(s("DIRECT"));
            global_list.push(s("REJECT"));
            global_list.push(s("PROXY"));
            let mut global_group = Mapping::new();
            global_group.insert(s("name"), s("GLOBAL"));
            global_group.insert(s("type"), s("select"));
            global_group.insert(s("proxies"), Value::Sequence(global_list));

            let groups = Value::Sequence(vec![
                Value::Mapping(proxy_group),
                Value::Mapping(global_group),
            ]);
            let rules = Value::Sequence(
                compiled_rules
                    .iter()
                    .map(|r| s(&mihomo_rule(r)))
                    .collect(),
            );

            let mut doc = Mapping::new();
            if platform == Platform::Mihomo {
                doc.insert(s("dns"), build_clash_dns(dns_cfg));
                doc.insert(s("mode"), s("rule"));
            }
            doc.insert(s("proxies"), Value::Sequence(proxies));
            doc.insert(s("proxy-groups"), groups);
            doc.insert(s("rules"), rules);

            let yaml = serde_yaml::to_string(&Value::Mapping(doc)).map_err(|e| e.to_string())?;
            Ok((yaml, "profile.yaml"))
        }
        Platform::QuantumultX => {
            let vless_nodes: Vec<&GeneratedNode> = nodes
                .iter()
                .filter(|n| n.protocol == "vless-reality")
                .collect();
            if vless_nodes.is_empty() {
                return Err("no Quantumult X compatible nodes (Quantumult X supports VLESS REALITY only)".to_string());
            }
            let mut node_lines = Vec::new();
            let mut tags = Vec::new();
            for (idx, n) in vless_nodes.iter().enumerate() {
                let tag = if vless_nodes.len() == 1 {
                    "NODE".to_string()
                } else {
                    format!("NODE-{}", idx + 1)
                };
                tags.push(tag.clone());
                let mut line = format!(
                    "vless={}:{},method=none,password={},obfs=over-tls,tls-verification=true,obfs-host={},reality-base64-pubkey={},",
                    n.server, n.port, n.uuid_or_pass, n.sni, n.pbk
                );
                if !n.sid.is_empty() {
                    line.push_str(&format!("reality-hex-shortid={},", n.sid));
                }
                if !n.flow.is_empty() {
                    line.push_str(&format!("vless-flow={},", n.flow));
                }
                line.push_str(&format!("fast-open=false,udp-relay=true,tag={}", tag));
                node_lines.push(line);
            }
            let rules_text = compiled_rules
                .iter()
                .filter_map(quantumult_rule)
                .collect::<Vec<_>>()
                .join("\n");
            let dns_servers = dns_cfg
                .default_nameserver
                .iter()
                .map(|ip| format!("server = {}", ip))
                .collect::<Vec<_>>()
                .join("\n");
            let ipv6_line = if dns_cfg.ipv6 { "" } else { "no-ipv6\n" };
            let conf = format!(
                "# Managed routing profile; import as a Quantumult X configuration.\n\
                 [general]\n\
                 server_check_url = https://www.gstatic.com/generate_204\n\
                 server_check_timeout = 5000\n\
                 fallback_udp_policy = reject\n\n\
                 [dns]\n\
                 no-system\n\
                 {}\
                 {}\n\n\
                 [policy]\n\
                 static = PROXY, {}\n\n\
                 [server_local]\n\
                 {}\n\n\
                 [filter_local]\n\
                 {}\n",
                ipv6_line,
                dns_servers,
                tags.join(", "),
                node_lines.join("\n"),
                rules_text
            );
            Ok((conf, "profile.conf"))
        }
    }
}

pub fn build_user_nodes(
    user: &User,
    inbounds: &[Inbound],
    public_host: &str,
    now_ts: i64,
) -> Vec<GeneratedNode> {
    build_user_nodes_for_grants(user, inbounds, None, public_host, now_ts)
}

/// Build user proxy nodes using STABLE node names (SPEC SUB-01: never append dynamic remaining quota/days
/// so clients keep their selected node across subscription refreshes) and strict user-inbound grants (USR-02).
pub fn build_user_nodes_for_grants(
    user: &User,
    inbounds: &[Inbound],
    allowed_inbound_ids: Option<&[i64]>,
    public_host: &str,
    _now_ts: i64,
) -> Vec<GeneratedNode> {
    let eligible: Vec<&Inbound> = inbounds
        .iter()
        .filter(|ib| {
            ib.enabled
                && allowed_inbound_ids
                    .map(|ids| ids.contains(&ib.id))
                    .unwrap_or(true)
        })
        .collect();

    // Detect duplicate remarks so stable names remain unique
    let mut remark_counts: HashMap<&str, usize> = HashMap::new();
    for ib in &eligible {
        *remark_counts.entry(ib.remark.as_str()).or_insert(0) += 1;
    }

    let mut nodes = Vec::new();
    for ib in eligible {
        let settings: serde_json::Value =
            serde_json::from_str(&ib.settings_json).unwrap_or(serde_json::json!({}));

        let base_name = if ib.remark.trim().is_empty() {
            ib.tag.clone()
        } else if remark_counts.get(ib.remark.as_str()).copied().unwrap_or(0) > 1 {
            format!("{} ({})", ib.remark.trim(), ib.tag)
        } else {
            ib.remark.trim().to_string()
        };

        if ib.protocol == "vless-reality" {
            let sni = settings
                .get("server_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(public_host)
                .to_string();
            let pbk = settings
                .get("public_key")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let sid = settings
                .get("short_ids")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let fp = settings
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("chrome")
                .to_string();

            let mut params = vec![
                ("type", "tcp".to_string()),
                ("encryption", "none".to_string()),
                ("security", "reality".to_string()),
                ("pbk", pbk.clone()),
                ("fp", fp.clone()),
                ("sni", sni.clone()),
                ("sid", sid.clone()),
                ("spx", "/".to_string()),
            ];
            if !user.vless_flow.is_empty() {
                params.push(("flow", user.vless_flow.clone()));
            }
            let query = params
                .iter()
                .map(|(k, v)| format!("{}={}", k, encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let uri = format!(
                "vless://{}@{}:{}?{}#{}",
                user.vless_uuid,
                public_host,
                ib.port,
                query,
                encode(&base_name)
            );
            nodes.push(GeneratedNode {
                client_id: 0,
                inbound_id: ib.id,
                protocol: "vless-reality".to_string(),
                name: base_name,
                server: public_host.to_string(),
                port: ib.port,
                uuid_or_pass: user.vless_uuid.clone(),
                flow: user.vless_flow.clone(),
                sni,
                pbk,
                sid,
                fingerprint: fp,
                uri,
            });
        } else if ib.protocol == "hysteria2" {
            let sni = settings
                .get("server_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(public_host)
                .to_string();
            let auth_str = format!("{}:{}", user.effective_core_id(), user.hy2_password);
            let uri = format!(
                "hysteria2://{}@{}:{}?sni={}#{}",
                encode(&auth_str),
                public_host,
                ib.port,
                encode(&sni),
                encode(&base_name)
            );
            nodes.push(GeneratedNode {
                client_id: 0,
                inbound_id: ib.id,
                protocol: "hysteria2".to_string(),
                name: base_name,
                server: public_host.to_string(),
                port: ib.port,
                uuid_or_pass: auth_str,
                flow: String::new(),
                sni,
                pbk: String::new(),
                sid: String::new(),
                fingerprint: String::new(),
                uri,
            });
        }
    }
    nodes
}

#[allow(dead_code)]
pub fn subscription_userinfo_header(user: &User) -> String {
    format!(
        "upload={}; download={}; total={}; expire={}",
        user.up_bytes.max(0),
        user.down_bytes.max(0),
        user.quota_bytes.max(0),
        user.expire_at.max(0)
    )
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn seq_owned(items: &[String]) -> Value {
    Value::Sequence(items.iter().map(|x| s(x)).collect())
}

fn build_clash_dns(cfg: &DnsTemplateConfig) -> Value {
    let mut dns = Mapping::new();
    dns.insert(s("default-nameserver"), seq_owned(&cfg.default_nameserver));
    dns.insert(s("direct-nameserver"), seq_owned(&cfg.direct_nameserver));
    dns.insert(s("enable"), Value::Bool(cfg.enable));
    dns.insert(s("enhanced-mode"), s(&cfg.enhanced_mode));
    dns.insert(s("fake-ip-filter"), seq_owned(&cfg.fake_ip_filter));
    dns.insert(s("fake-ip-range"), s(&cfg.fake_ip_range));
    dns.insert(s("ipv6"), Value::Bool(cfg.ipv6));
    dns.insert(s("nameserver"), seq_owned(&cfg.nameserver));
    dns.insert(
        s("proxy-server-nameserver"),
        seq_owned(&cfg.proxy_server_nameserver),
    );
    Value::Mapping(dns)
}

fn node_to_clash_map(n: &GeneratedNode) -> Value {
    let mut m = Mapping::new();
    m.insert(s("name"), s(&n.name));
    if n.protocol == "vless-reality" {
        m.insert(s("type"), s("vless"));
        m.insert(s("server"), s(&n.server));
        m.insert(s("port"), Value::Number(n.port.into()));
        m.insert(s("uuid"), s(&n.uuid_or_pass));
        m.insert(s("network"), s("tcp"));
        m.insert(s("tls"), Value::Bool(true));
        m.insert(s("udp"), Value::Bool(true));
        if !n.flow.is_empty() {
            m.insert(s("flow"), s(&n.flow));
        }
        m.insert(s("servername"), s(&n.sni));
        m.insert(s("client-fingerprint"), s(&n.fingerprint));
        let mut ro = Mapping::new();
        ro.insert(s("public-key"), s(&n.pbk));
        ro.insert(s("short-id"), s(&n.sid));
        // Required for Xray-core >= v26.9.8 REALITY PQ ClientHello compatibility (SUB-01-B)
        ro.insert(s("support-x25519mlkem768"), Value::Bool(true));
        m.insert(s("reality-opts"), Value::Mapping(ro));
    } else if n.protocol == "hysteria2" {
        m.insert(s("type"), s("hysteria2"));
        m.insert(s("server"), s(&n.server));
        m.insert(s("port"), Value::Number(n.port.into()));
        m.insert(s("password"), s(&n.uuid_or_pass));
        m.insert(s("sni"), s(&n.sni));
        m.insert(s("skip-cert-verify"), Value::Bool(false));
        m.insert(s("up"), s("50 Mbps"));
        m.insert(s("down"), s("200 Mbps"));
    }
    Value::Mapping(m)
}

pub fn render_subscription(
    platform: Platform,
    user: &User,
    inbounds: &[Inbound],
    public_host: &str,
    include_direct_in_proxy_group: bool,
) -> Result<(String, &'static str), String> {
    render_subscription_with_options(
        platform,
        user,
        inbounds,
        None,
        public_host,
        include_direct_in_proxy_group,
        None,
    )
}

pub fn render_subscription_with_options(
    platform: Platform,
    user: &User,
    inbounds: &[Inbound],
    allowed_inbound_ids: Option<&[i64]>,
    public_host: &str,
    include_direct_in_proxy_group: bool,
    template: Option<&RoutingTemplateConfig>,
) -> Result<(String, &'static str), String> {
    render_subscription_with_direct_hosts(
        platform,
        user,
        inbounds,
        allowed_inbound_ids,
        public_host,
        include_direct_in_proxy_group,
        template,
        &[],
    )
}

pub fn render_subscription_with_direct_hosts(
    platform: Platform,
    user: &User,
    inbounds: &[Inbound],
    allowed_inbound_ids: Option<&[i64]>,
    public_host: &str,
    include_direct_in_proxy_group: bool,
    template: Option<&RoutingTemplateConfig>,
    extra_direct_targets: &[String],
) -> Result<(String, &'static str), String> {
    let now_ts = Utc::now().timestamp();
    if !user.is_active(now_ts) {
        return Err("subscription inactive".to_string());
    }
    let nodes = build_user_nodes_for_grants(user, inbounds, allowed_inbound_ids, public_host, now_ts);
    render_nodes_subscription_with_direct_hosts(
        platform,
        &nodes,
        include_direct_in_proxy_group,
        template,
        extra_direct_targets,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_inbounds() -> Vec<Inbound> {
        vec![
            Inbound {
                id: 1,
                tag: "in-443-tcp".into(),
                remark: "Node-VLESS".into(),
                protocol: "vless-reality".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: serde_json::json!({
                    "dest": "127.0.0.1:45153",
                    "server_name": "node.example.com",
                    "public_key": "TestPublicKey123",
                    "short_ids": ["a1b2c3d4"],
                    "fingerprint": "chrome"
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            },
            Inbound {
                id: 2,
                tag: "in-443-udp".into(),
                remark: "Node-HY2".into(),
                protocol: "hysteria2".into(),
                listen: "0.0.0.0".into(),
                port: 443,
                enabled: true,
                settings_json: serde_json::json!({
                    "server_name": "node.example.com"
                })
                .to_string(),
                total_up: 0,
                total_down: 0,
                version: 1,
            },
        ]
    }

    fn sample_user() -> User {
        User {
            id: 1,
            name: "vless".into(),
            core_id: "vless".into(),
            sub_token: "rnctesttoken1234".into(),
            vless_uuid: "11111111-2222-4333-8444-555555555555".into(),
            vless_flow: "xtls-rprx-vision".into(),
            hy2_password: "StrongHy2Password99".into(),
            enabled: true,
            up_bytes: 1024 * 1024 * 1024,
            down_bytes: 2 * 1024 * 1024 * 1024,
            quota_bytes: 200 * 1024 * 1024 * 1024,
            expire_at: Utc::now().timestamp() + 100 * 86400,
            note: String::new(),
            created_at: 0,
            version: 1,
            total_up_lifetime: 1024 * 1024 * 1024,
            total_down_lifetime: 2 * 1024 * 1024 * 1024,
            last_active_at: 0,
            last_sub_at: 0,
            auto_reset_enabled: false,
            reset_day: 1,
            last_reset_period: String::new(),
            last_reset_at: 0,
        }
    }

    #[test]
    fn test_exact_931_rules_and_order() {
        let rules = all_rules();
        assert_eq!(rules.len(), 931);
        assert_eq!(mihomo_rule(&rules[0]), "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
        assert_eq!(mihomo_rule(&rules[rules.len() - 2]), "GEOIP,CN,DIRECT");
        assert_eq!(mihomo_rule(&rules[rules.len() - 1]), "MATCH,PROXY");
    }

    #[test]
    fn test_all_four_platforms_and_stable_node_names() {
        let ibs = sample_inbounds();
        let mut u = sample_user();

        let n1 = build_user_nodes(&u, &ibs, "node.example.com", 1000);
        // Simulate traffic change and day rollover -> node names MUST remain 100% identical (SUB-01)
        u.down_bytes += 50_000_000_000;
        let n2 = build_user_nodes(&u, &ibs, "node.example.com", 1000 + 86400 * 5);
        assert_eq!(n1[0].name, "Node-VLESS");
        assert_eq!(n1[1].name, "Node-HY2");
        assert_eq!(n1[0].name, n2[0].name);
        assert_eq!(n1[1].name, n2[1].name);

        let (mihomo, fname) = render_subscription(Platform::Mihomo, &u, &ibs, "node.example.com", false).unwrap();
        assert_eq!(fname, "profile.yaml");
        let parsed: serde_yaml::Value = serde_yaml::from_str(&mihomo).unwrap();
        assert_eq!(parsed["proxies"].as_sequence().unwrap().len(), 2);
        assert_eq!(
            parsed["proxies"][0]["reality-opts"]["support-x25519mlkem768"].as_bool(),
            Some(true)
        );
        assert_eq!(parsed["rules"].as_sequence().unwrap().len(), 932);
        assert_eq!(
            parsed["rules"][0].as_str().unwrap(),
            "DOMAIN,node.example.com,DIRECT"
        );
        assert!(parsed["dns"].is_mapping());
        let global_proxies = parsed["proxy-groups"][1]["proxies"].as_sequence().unwrap();
        assert_eq!(global_proxies[2].as_str().unwrap(), "DIRECT");
        assert_eq!(global_proxies[3].as_str().unwrap(), "REJECT");
        assert_eq!(global_proxies[4].as_str().unwrap(), "PROXY");

        let (sr, _) = render_subscription(Platform::Shadowrocket, &u, &ibs, "node.example.com", false).unwrap();
        let sr_parsed: serde_yaml::Value = serde_yaml::from_str(&sr).unwrap();
        assert!(sr_parsed.get("dns").is_none());
        assert_eq!(sr_parsed["proxies"].as_sequence().unwrap().len(), 2);
        assert_eq!(
            sr_parsed["rules"][0].as_str().unwrap(),
            "DOMAIN,node.example.com,DIRECT"
        );

        let (qx, qfname) = render_subscription(Platform::QuantumultX, &u, &ibs, "node.example.com", false).unwrap();
        assert_eq!(qfname, "profile.conf");
        assert!(qx.contains("reality-base64-pubkey=TestPublicKey123"));
        assert!(qx.contains("host, node.example.com, direct"));
        assert!(!qx.contains("hysteria2"));

        let (raw_b64, rfname) = render_subscription(Platform::Raw, &u, &ibs, "node.example.com", false).unwrap();
        assert_eq!(rfname, "nodes.txt");
        let decoded = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(raw_b64).unwrap()).unwrap();
        assert!(decoded.contains("vless://11111111-2222-4333-8444-555555555555@node.example.com:443"));
        assert!(decoded.contains("hysteria2://vless%3AStrongHy2Password99@node.example.com:443"));
    }

    #[test]
    fn test_server_host_and_public_ip_direct_rules_skip_private_ips() {
        let ibs = sample_inbounds();
        let u = sample_user();
        let extras = vec![
            "203.0.113.10".to_string(),
            "172.17.0.1".to_string(),
            "127.0.0.1".to_string(),
            "2001:db8::1".to_string(),
        ];
        let (mihomo, _) = render_subscription_with_direct_hosts(
            Platform::Mihomo,
            &u,
            &ibs,
            None,
            "node.example.com",
            true,
            None,
            &extras,
        )
        .unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&mihomo).unwrap();
        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(rules[0], "DOMAIN,node.example.com,DIRECT");
        assert_eq!(rules[1], "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve");
        assert_eq!(rules[2], "IP-CIDR6,2001:db8::1/128,DIRECT,no-resolve");
        assert!(!rules.iter().any(|r| r.contains("172.17.0.1")));
        assert!(!rules.iter().any(|r| r.contains("127.0.0.1/32")));
    }
}
