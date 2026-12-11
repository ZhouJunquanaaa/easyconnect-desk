export type EngineState = "stopped" | "starting" | "running" | "reconnecting" | "error";

export interface StatsSnapshot {
  bytes_tx: number;
  bytes_rx: number;
  packets_tx: number;
  packets_rx: number;
  active_tcp: number;
  active_udp: number;
  total_tcp_conns: number;
}

export interface NetworkInterfaceInfo {
  name: string;
  ipv4: string[];
  ipv6: string[];
  is_virtual: boolean;
  is_clash_tun: boolean;
  is_loopback: boolean;
  is_recommended_physical: boolean;
}

export interface NetworkDiagnostics {
  clash_tun_detected: boolean;
  clash_tun_interface: string | null;
  clash_tun_ip: string | null;
  selected_physical_interface: string | null;
  selected_physical_ip: string | null;
  bypass_fake_ip_enabled: boolean;
  interfaces: NetworkInterfaceInfo[];
}

export interface SysProxySnapshot {
  state: "on" | "off" | "conflict" | "unsupported" | string;
  pac_url: string | null;
  chain_proxy: string | null;
  conflict_reason: string | null;
}

export interface ResourceSummary {
  dns_servers: string[];
  domain_rules: string[];
  ip_rules_count: number;
  ip_rules_preview: string[];
}

export interface EngineStatus {
  state: EngineState;
  state_text: string;
  server: string;
  username: string;
  client_ip: string | null;
  socks_addr: string | null;
  http_addr: string | null;
  started_at: number | null;
  last_error: string | null;
  stats: StatsSnapshot;
  diagnostics: NetworkDiagnostics;
  sys_proxy: SysProxySnapshot;
  ssh_rule: string;
  resources: ResourceSummary;
}

export interface PortForwardingRule {
  network_type: "tcp" | "udp" | string;
  bind_address: string;
  remote_address: string;
}

export interface CustomDnsEntry {
  host_name: string;
  ip: string;
}

export interface Config {
  protocol: string;
  server_address: string;
  server_port: number;
  username: string;
  password: string;
  totp_secret: string;
  twf_id: string;
  socks_bind: string;
  socks_user: string;
  socks_passwd: string;
  http_bind: string;
  dial_direct_proxy: string;
  disable_server_config: boolean;
  disable_private_subnets: boolean;
  skip_domain_resource: boolean;
  disable_multi_line: boolean;
  proxy_all: boolean;
  custom_proxy_domain: string[];
  disable_remote_dns: boolean;
  remote_dns_server: string;
  secondary_dns_server: string;
  dns_ttl: number;
  dns_server_bind: string;
  local_dns_server: string;
  custom_dns: CustomDnsEntry[];
  disable_keep_alive: boolean;
  keep_alive_url: string;
  auto_reconnect: boolean;
  bind_interface: string;
  auto_detect_interface: boolean;
  bypass_clash_fake_ip: boolean;
  enable_system_pac: boolean;
  enable_ssh_config: boolean;
  auto_connect: boolean;
  auto_check_updates: boolean;
  port_forwarding: PortForwardingRule[];
  debug_dump: boolean;
}

export interface AccountSummary {
  username: string;
  note?: string | null;
}

export interface ClashVergeIntegration {
  clash_verge_detected: boolean;
  clash_verge_config_dir: string | null;
  socks_addr: string;
  extend_script_js: string;
  merge_yaml: string;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export interface ChallengePayload {
  kind: "sms" | "totp" | "captcha" | "cert";
  message: string;
  captcha_base64: string | null;
}

export type NavTab = "dashboard" | "coexist" | "accounts" | "rules" | "logs" | "settings";
export type ThemeMode = "light" | "dark";
