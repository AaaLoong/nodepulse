export type TabId =
  | "overview"
  | "inbounds"
  | "subscriptions"
  | "rules"
  | "traffic"
  | "access"
  | "cores"
  | "backups"
  | "audit"
  | "logs"
  | "settings";

export interface AuthStatusResponse {
  authenticated: boolean;
  username?: string | null;
  session_id?: string;
  reason_code?: string;
  server_time: number;
  issued_at?: number | null;
  last_user_activity_at?: number | null;
  idle_expires_at?: number | null;
  absolute_expires_at?: number | null;
  effective_expires_at?: number | null;
  idle_timeout_secs?: number;
  absolute_ttl_secs?: number;
  policy_version: number;
  request_id?: string;
}

export interface CoreStatus {
  name: string;
  service: string;
  active: boolean;
  state_text: string;
  pid?: number;
  version: string;
  config_path: string;
  api_reachable: boolean;
}

export interface SystemMetrics {
  cpu_percent: number;
  mem_used_mb: number;
  mem_total_mb: number;
  live_up_bps: number;
  live_down_bps: number;
  proxy_up_bps: number;
  proxy_down_bps: number;
  uptime_secs: number;
  poll_interval_secs?: number;
  collector_degraded?: boolean;
}

export interface TrafficPoint {
  ts: number;
  up_bps: number;
  down_bps: number;
  up_delta?: number;
  down_delta?: number;
  proxy_up_bps?: number;
  proxy_down_bps?: number;
  gap?: boolean;
}

export interface ConfigSyncSummary {
  target_version: number;
  applied_version: number;
  desired_revision: number;
  applied_revision: number;
  pending: boolean;
  status: string;
  last_error: string;
  last_applied_at: number;
}

export interface AlertItem {
  id?: number;
  category?: string;
  severity?: string;
  message: string;
  created_at?: number;
}

export interface InboundItem {
  id: number;
  tag: string;
  remark: string;
  protocol: "vless-reality" | "hysteria2" | string;
  listen: string;
  port: number;
  enabled: boolean;
  settings_json: string;
  has_private_key?: boolean;
  has_stats_secret?: boolean;
  secrets_redacted?: boolean;
  total_up: number;
  total_down: number;
  version: number;
  runtime_status?: "online" | "pending" | "core_down" | "disabled" | string;
  granted_users?: number;
  active_granted_users?: number;
}

export interface OverviewResponse {
  region_label: string;
  public_host: string;
  business_timezone: string;
  business_tz_offset_secs: number;
  total_used_bytes: number;
  total_quota_bytes: number;
  online_inbounds: number;
  total_inbounds: number;
  active_users: number;
  total_users: number;
  total_clients: number;
  system: SystemMetrics;
  cores: CoreStatus[];
  inbounds: InboundItem[];
  traffic_24h: TrafficPoint[];
  config_sync: ConfigSyncSummary;
  alerts: AlertItem[];
}

export interface SubscriptionUrls {
  universal: string;
  clash: string;
  qx: string;
  raw: string;
}

export interface NodeUriItem {
  client_id?: number;
  inbound_id?: number;
  name: string;
  protocol: string;
  uri: string;
}

export interface ClientSummary {
  id: number;
  user_id?: number;
  name: string;
  protocol: "vless-reality" | "hysteria2" | string;
  core_identity: string;
  cred_version: number;
  enabled: boolean;
  active: boolean;
  expire_at: number;
  effective_expire_at?: number;
  inbound_ids: number[];
  up_bytes: number;
  down_bytes: number;
  used_bytes?: number;
  sub_token_preview?: string;
  note?: string;
  vless_flow?: string;
  online_conns: number | null;
  online_conns_unavailable_reason?: string | null;
  version: number;
  is_default?: boolean;
}

export interface UserItem {
  id: number;
  name: string;
  core_id: string;
  version: number;
  secrets_redacted: boolean;
  sub_token_preview: string;
  has_vless_uuid: boolean;
  vless_flow: string;
  has_hy2_password: boolean;
  enabled: boolean;
  active: boolean;
  over_quota: boolean;
  expired: boolean;
  disable_reasons: string[];
  up_bytes: number;
  down_bytes: number;
  used_bytes: number;
  total_up_lifetime: number;
  total_down_lifetime: number;
  quota_bytes: number;
  expire_at: number;
  note: string;
  auto_reset_enabled: boolean;
  reset_day: number;
  last_reset_period: string;
  last_reset_at: number;
  inbound_ids: number[];
  client_count: number;
  protocols: string[];
  clients_summary: ClientSummary[];
  last_active_at: number;
  last_sub_at: number;
  online_conns: number | null;
  online_conns_scope?: string | null;
  online_conns_unavailable_reason?: string | null;
}

export interface RevealedUserSecrets {
  id: number;
  name: string;
  scope: string;
  scope_warning: string;
  sub_token: string;
  vless_uuid: string;
  vless_flow: string;
  hy2_password: string;
  urls: SubscriptionUrls;
  nodes: NodeUriItem[];
}

export interface RevealedClientSecrets {
  id: number;
  user_id: number;
  name: string;
  protocol: string;
  core_identity: string;
  cred_version: number;
  scope: string;
  sub_token: string;
  vless_uuid: string | null;
  vless_flow: string | null;
  hy2_password: string | null;
  inbound_ids: number[];
  urls: SubscriptionUrls;
  nodes: NodeUriItem[];
}

export interface SubscriptionPreviewResponse {
  scope: string;
  filename: string;
  content: string;
  secrets_redacted: boolean;
  node_count?: number;
}

export interface RuleTemplateConfig {
  private_cidrs?: string[];
  apple_direct?: string[];
  china_direct?: string[];
  custom_rules?: Array<{
    kind: string;
    value: string;
    action: string;
    no_resolve?: boolean;
    position?: string;
  }>;
  include_proxylite?: boolean;
  geoip_cn_direct?: boolean;
  final_action?: string;
  dns?: {
    enable?: boolean;
    ipv6?: boolean;
    enhanced_mode?: string;
    fake_ip_range?: string;
    fake_ip_filter?: string[];
    default_nameserver?: string[];
    proxy_server_nameserver?: string[];
    direct_nameserver?: string[];
    nameserver?: string[];
  };
  [key: string]: unknown;
}

export interface RuleValidationReport {
  valid: boolean;
  rule_count: number;
  checksum: string;
  warnings?: string[];
  unsupported_by_platform?: Record<string, string[]>;
}

export interface RuleVersionItem {
  version: number;
  name: string;
  status: string;
  checksum: string;
  note: string;
  created_by: string;
  created_at: number;
}

export interface RuleTemplatesResponse {
  active_version: number;
  active_name: string;
  active_updated_at: number;
  config: RuleTemplateConfig | null;
  report: RuleValidationReport | null;
  versions: RuleVersionItem[];
}

export interface AggregateSeriesRow {
  period_key: string;
  user_id: number;
  user_label: string;
  user_deleted: boolean;
  protocol: string;
  inbound_tag: string;
  up_bytes: number;
  down_bytes: number;
  total_bytes: number;
}

export interface StatsSummaryResponse {
  granularity: string;
  totals: { up_bytes: number; down_bytes: number; total_bytes: number };
  series: AggregateSeriesRow[];
}

export interface StatsStorageResponse {
  db_file_bytes?: number;
  disk?: { used_percent?: number; free_bytes?: number; total_bytes?: number };
}

export interface AccessDetailItem {
  id: number;
  connected_at: number;
  user_id: number;
  user_label: string;
  user_deleted: boolean;
  protocol: string;
  inbound_tag: string;
  dest_host: string;
  dest_ip: string;
  dest_port: number | null;
  dest_port_display: string;
  up_bytes: number | null;
  down_bytes: number | null;
  app_category: string;
  classification_basis: string;
  classification_version: string;
  unavailable_fields: string[];
}

export interface AccessDetailsResponse {
  items: AccessDetailItem[];
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
  retention_days: number;
  collector_errors: Array<{ source: string; last_error: string }>;
  collector_gaps: Array<{ source: string; started_at: number }>;
}

export interface AccessSourceItem {
  active_connections: number | null;
  source_ip: string;
  location: string;
  inbound_tags: string[];
  emails: string[];
  up: number;
  down: number;
  up_rate: number;
  down_rate: number;
  connections: number;
  targets: number;
  last_seen: number;
  recent_active: boolean;
}

export interface AccessInboundOption {
  id?: number;
  tag: string;
  remark?: string;
  protocol?: string;
  port: number;
}

export interface AccessClientOption {
  id?: number;
  name: string;
  identity: string;
  aliases?: string[];
  protocol?: string;
  deleted?: boolean;
}

export interface AccessAnalyticsSnapshot {
  status: "collecting" | "waiting" | "stale" | "error" | string;
  updated_at: number;
  geo_ready?: boolean;
  dropped?: number;
  corrupt?: number;
  totals: {
    up: number;
    down: number;
    up_rate: number;
    down_rate: number;
    connections: number;
    source_count: number;
    target_count: number;
  };
  sources: AccessSourceItem[];
  inbound_options?: AccessInboundOption[];
  client_options?: AccessClientOption[];
  collector_enabled?: boolean;
  protocol_note?: string;
}

export interface AccessApplicationSummary {
  id: string;
  name: string;
  up: number;
  down: number;
  up_rate: number;
  down_rate: number;
  connections: number;
  targets: number;
  last_seen: number;
  recent_active: boolean;
}

export interface AccessApplicationRule {
  kind: string;
  pattern: string;
  source: string;
}

export interface AccessApplicationDestination {
  target: string;
  port: number;
  network: string;
  outbound: string;
  up: number;
  down: number;
  connections: number;
  rules: AccessApplicationRule[];
}

export interface AccessApplicationsResponse {
  applications: AccessApplicationSummary[];
  details?: {
    id: string;
    name: string;
    page: number;
    page_size: number;
    total: number;
    items: AccessApplicationDestination[];
  };
}

export interface BuildInfo {
  version: string;
  git_sha: string;
  git_dirty?: boolean;
  build_time?: string;
  target?: string;
  profile?: string;
}

export interface CertInfoSummary {
  subject: string;
  path: string;
  not_after: string;
  days_remaining: number;
}

export interface CoresResponse {
  cores: CoreStatus[];
  cert: CertInfoSummary | null;
  config_sync: ConfigSyncSummary;
  collector: { interval_secs: number; degraded: boolean };
  build: BuildInfo;
  schema_version: number;
}

export interface DiagnosticsCheck {
  id?: string;
  name?: string;
  status?: string;
  ok?: boolean;
  detail?: string;
  message?: string;
}

export interface DiagnosticsResponse {
  diagnostics: {
    overall_status: string;
    checks: DiagnosticsCheck[];
  };
}

export interface CertCheckHistoryItem {
  checked_at: number;
  days_remaining: number;
  domain_matched: boolean;
  permissions_ok: boolean;
  hook_ok: boolean;
  tls_handshake_ok: boolean;
  tls_handshake_detail?: string;
  overall_ok: boolean;
  error_message?: string;
}

export interface CertStatusResponse {
  cert_path: string;
  key_path: string;
  expected_domain: string;
  disk_cert: CertInfoSummary | null;
  permissions?: { ok: boolean; detail: string };
  hook?: { path: string; ok: boolean; detail: string };
  endpoints?: {
    nginx_tls?: { ok: boolean; matches_disk: boolean; detail: string };
    hy2_quic?: { ok: boolean; matches_disk: boolean; detail: string };
  };
  stale_loaded_cert?: boolean;
  history: CertCheckHistoryItem[];
}

export interface XrayReleaseItem {
  tag: string;
  name: string;
  published_at: string;
  prerelease: boolean;
  deployable: boolean;
  undeployable_reason?: string;
  matched_asset?: { asset_name: string; size: number } | null;
}

export interface XrayReleasesResponse {
  page: number;
  per_page: number;
  has_next_page: boolean;
  from_cache: boolean;
  stale: boolean;
  rate_limited: boolean;
  retry_after_at: number;
  github_error?: string | null;
  current_version?: string;
  platform?: { platform_key: string; expected_asset_name: string };
  releases: XrayReleaseItem[];
}

export interface XrayInstalledVersion {
  tag: string;
  sha256: string;
  is_current: boolean;
  offline_rollback_ready: boolean;
  status: string;
}

export interface XrayTaskItem {
  task_id: string;
  kind: "upgrade" | "rollback" | string;
  from_version: string;
  target_tag: string;
  asset_name?: string;
  status: string;
  error_message?: string;
  rollback_result?: string;
  created_at: number;
}

export interface BackupRecord {
  id: string;
  filename: string;
  source: "manual" | "imported" | string;
  format_version: number;
  schema_version: number;
  include_stats: boolean;
  size_bytes: number;
  sha256: string;
  note: string;
  created_at: number;
  file_exists?: boolean;
}

export interface BackupVerifyReport {
  valid: boolean;
  file_exists: boolean;
  file_sha256_ok: boolean;
  integrity_check: string;
  schema_version: number;
  schema_compatible: boolean;
  errors?: string[];
}

export interface BackupRestorePreview {
  preview_id: string;
  current_total_quota_bytes: number;
  backup_total_quota_bytes: number;
  current_total_used_bytes: number;
  backup_total_used_bytes: number;
  users_added?: unknown[];
  users_removed?: unknown[];
  users_modified?: unknown[];
  inbounds_added?: unknown[];
  inbounds_removed?: unknown[];
  inbounds_modified?: unknown[];
  warnings?: string[];
  [key: string]: unknown;
}

export interface WebhookConfigView {
  id: number;
  name: string;
  url_masked: string;
  has_secret: boolean;
  secret_masked: string;
  enabled: boolean;
  min_severity: string;
  max_retries: number;
  dedup_window_secs: number;
  timeout_secs: number;
}

export interface WebhookDeliveryRecord {
  id: number;
  created_at: number;
  event_type: string;
  dedup_key: string;
  severity: string;
  status: string;
  http_status: number;
  attempts: number;
  error_message: string;
  message: string;
}

export interface AuditLogItem {
  id: number;
  ts: number;
  actor: string;
  action: string;
  object_type: string;
  object_id: string;
  result: string;
  request_id: string;
  detail_json: string;
}

export interface AuditLogsResponse {
  items: AuditLogItem[];
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
}

export interface SettingsResponse {
  region_label: string;
  public_host: string;
  public_sub_port: number;
  raw_prefix: string;
  clash_prefix: string;
  admin_base_path: string;
  business_timezone: string;
  schema_version: number;
  build: BuildInfo;
}

export interface AdminSessionItem {
  id: string;
  client_ip: string;
  created_at: number;
  last_seen_at: number;
  is_current: boolean;
}
