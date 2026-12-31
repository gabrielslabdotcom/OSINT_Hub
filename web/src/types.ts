export type CollectorName =
  | "dns"
  | "crtsh"
  | "rdap"
  | "mail_auth"
  | "github"
  | "shodan"
  | "kev"
  | "securitytrails"
  | "pdcp"
  | "virustotal"
  | "censys"
  | "hunter"
  | "tomba"
  | "phone_enrich"
  | "urlscan"
  | "urlscan_submit"
  | "leakix"
  | "ipinfo"
  | "greynoise"
  | "abuseipdb"
  | "hibp"
  | "user_scanner"
  | "virustotal_urls";
export type CollectorState = "idle" | "running" | "ok" | "skipped" | "error";
export type InvestigationMode = "domain" | "people" | "both" | "email";
export type ScanDepth = "quick" | "standard" | "full";

export type CollectorStatus = {
  name: string;
  status: "ok" | "skipped" | "error";
  records: number;
  error: string | null;
  duration_ms: number | null;
};

export type HubStatus = {
  version: string;
  collectors: Record<
    string,
    { configured: boolean; needs_key: boolean; label: string }
  >;
  llm: Record<
    string,
    { configured: boolean; reachable: boolean; model: string | null; label: string }
  >;
  env_hint: string;
};

export type AIService = {
  id: string;
  label: string;
  has_key: boolean;
  key_required: boolean;
  key_env: string;
  keys_url: string | null;
  model: string;
  /** Null when the address cannot be changed. */
  base_url: string | null;
  ready: boolean;
};

export type AISettings = {
  services: AIService[];
  /** Whether this browser may change them right now. */
  editable: boolean;
  has_password: boolean;
};

export type Artifacts = {
  bundle: boolean;
  manifest: boolean;
  report: boolean;
  correlations: boolean;
  /** Services that have analyzed this run. */
  analyses: string[];
  targets: boolean;
  phase2: boolean;
  raw_response: boolean;
};

export type RunSummary = {
  run_id: string;
  domain: string | null;
  mode?: InvestigationMode;
  target_label?: string | null;
  scan_depth?: ScanDepth;
  started_at: string | null;
  finished_at: string | null;
  collectors: CollectorStatus[];
  counts: Record<string, number>;
  artifacts: Artifacts;
};

export type DnsRecord = {
  name: string;
  rtype: string;
  value: string;
  priority: number | null;
  entity_id: string;
};

export type Certificate = {
  common_name: string;
  issuer: string;
  not_after: string;
  names: string[];
  entity_id: string;
};

export type InternetService = {
  ip: string;
  port: number;
  service: string;
  product?: string;
  version?: string;
  http_title: string | null;
  banner: string | null;
  hostnames: string[];
  in_scope?: boolean;
  transport?: string;
  cpe?: string[];
  info?: string;
  http_server?: string;
  http_components?: string[];
  redirects?: string;
  vulns?: string[];
  ssl_expired?: boolean;
  ssl_self_signed?: boolean;
  tls_versions?: string[];
  entity_id: string;
};

export type Host = {
  ip: string;
  hostnames: string[];
  services: InternetService[];
  vulns?: string[];
  org?: string;
  asn?: string;
  in_scope?: boolean;
  tags?: string[];
  os?: string;
  isp?: string;
  last_update?: string;
  country?: string;
  city?: string;
  entity_id: string;
};

export type HotCveMatch = {
  cve_id: string;
  vendor: string;
  product: string;
  name: string;
  date_added: string;
  source: "shodan" | "fingerprint";
  confidence?: "confirmed" | "suspected";
  evidence?: string;
  matched_service: string;
  required_action?: string;
  short_description?: string;
  known_ransomware?: string;
  entity_id: string;
};

export type RepoFinding = {
  repo: string;
  file: string;
  match: string;
  author: string | null;
  url: string | null;
  entity_id: string;
};

export type EmailRecord = {
  email: string;
  first_name?: string;
  last_name?: string;
  position?: string;
  department?: string;
  type?: string;
  confidence?: number | null;
  phone?: string;
  linkedin?: string;
  seniority?: string;
  source?: string;
  entity_id: string;
};

export type BreachRecord = {
  email: string;
  name: string;
  breach_date?: string;
  entity_id: string;
};

export type IpIntel = {
  ip: string;
  org?: string;
  asn?: string;
  hostname?: string;
  greynoise_classification?: string;
  greynoise_noise?: boolean | null;
  greynoise_riot?: boolean | null;
  greynoise_name?: string;
  greynoise_last_seen?: string;
  abuse_score?: number | null;
  abuse_usage_type?: string;
  abuse_isp?: string;
  entity_id: string;
};

export type UrlScanRecord = {
  url: string;
  title?: string;
  ip?: string;
  scan_url?: string;
  entity_id: string;
};

export type LeakRecord = {
  ip?: string;
  hostname?: string;
  port?: number;
  protocol?: string;
  plugin?: string;
  event?: string;
  kind?: string;
  entity_id: string;
};

export type VtDomain = {
  domain: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  categories: string[];
  subdomains: string[];
  resolutions: string[];
  entity_id: string;
};

export type ProfileFinding = {
  seed_type: "email" | "username";
  seed: string;
  platform: string;
  category?: string;
  status: "found" | "not_found" | "unknown" | "skipped";
  url?: string;
  metadata?: Record<string, unknown>;
  source?: string;
  entity_id: string;
};

export type EmailAuthResults = {
  spf?: string;
  dkim?: string;
  dmarc?: string;
  raw?: string;
};

export type EmailIncident = {
  subject?: string;
  date?: string;
  message_id?: string;
  from_address?: string;
  from_display?: string;
  from_domain?: string;
  return_path?: string;
  return_path_domain?: string;
  auth_results?: EmailAuthResults;
  sending_ips?: string[];
  urls?: string[];
  url_hosts?: string[];
  investigation_domains?: string[];
  lookalike_google?: boolean;
  has_arc?: boolean;
  has_x_google?: boolean;
  fingerprint?: string;
  entity_id?: string;
};

export type RdapRecord = {
  domain: string;
  registrar?: string;
  created?: string;
  updated?: string;
  expires?: string;
  nameservers?: string[];
  status?: string[];
  rdap_url?: string;
  entity_id: string;
};

export type RedirectChain = {
  start_url: string;
  final_url?: string;
  final_host?: string;
  blocked_reason?: string;
  hops?: { url: string; status_code: number; location?: string }[];
  entity_id: string;
};

export type Bundle = {
  domain: string;
  collected_at: string;
  mode?: InvestigationMode;
  target_label?: string;
  dns_records: DnsRecord[];
  certificates: Certificate[];
  hosts: Host[];
  github_findings: RepoFinding[];
  discovered_hostnames: string[];
  hot_cves?: HotCveMatch[];
  emails?: EmailRecord[];
  breaches?: BreachRecord[];
  ip_intel?: IpIntel[];
  url_scans?: UrlScanRecord[];
  leaks?: LeakRecord[];
  vt_domain?: VtDomain | null;
  profile_findings?: ProfileFinding[];
  email_incident?: EmailIncident | null;
  rdap?: RdapRecord[];
  redirect_chains?: RedirectChain[];
  vt_urls?: Record<string, unknown>[];
};

export type Correlation = {
  data_points: string[];
  relationship: string;
  offensive_relevance: string;
};

export type AttackVector = {
  vector: string;
  target: string;
  confidence: string;
  impact: string;
  rationale: string;
  prerequisites?: string;
};

export type HighValueTarget = {
  name: string;
  type: string;
  value: string;
  access_potential: string;
};

export type ExploitationPath = {
  finding: string;
  entity_ids?: string[];
  attacker_goal?: string;
  sequence?: string[];
  if_successful?: string;
  defender_check?: string;
};

export type AttackPathStep = {
  step: string;
  evidence: string;
  why_it_matters: string;
};

export type Analysis = {
  target_summary: string;
  technology_stack: string[];
  relationships: Correlation[];
  /** Prefer objects; string items are coerced in the UI for LLM shape drift. */
  attack_vectors: Array<AttackVector | string>;
  high_value_targets: Array<HighValueTarget | string>;
  recommended_next_steps: string[];
  exploitation_paths?: Array<ExploitationPath | string>;
  delivery_assessment?: string;
  infrastructure_map?: string[];
  likely_intent?: string;
  attack_path_steps?: AttackPathStep[];
  defensive_actions?: string[];
};

export type TargetRow = {
  priority: number;
  vector: string;
  target: string;
  confidence: string;
  impact: string;
  rationale: string;
  finding?: string;
  next_action?: string | null;
};

export type CompareResult = {
  metrics: { name: string; local: number; claude: number }[];
  local_only: string[];
  claude_only: string[];
  both: string[];
};

export type JobEvent = {
  ts?: string;
  stage: string;
  collector: string | null;
  status: string;
  message: string;
  records?: number | null;
  error?: string | null;
  run_id?: string | null;
  domain?: string | null;
  target_label?: string | null;
  mode?: InvestigationMode | null;
  provider?: string | null;
  duration_ms?: number | null;
};

export type Phase2Link = { label: string; url: string };

export type Phase2Task = {
  id: string;
  kind: string;
  title: string;
  why: string;
  entity_ids: string[];
  next_action: string;
  steps: string[];
  links: Phase2Link[];
  status: "open" | "done";
  priority: number;
};

export type Phase2Service = {
  rank: number;
  category: string;
  ip: string;
  port: number;
  transport: string;
  product: string;
  version: string;
  hostnames: string[];
  title: string;
  server: string;
  components: string[];
  cpe: string[];
  tags: string[];
  last_seen: string;
  location: string;
  cves: string[];
  kev: {
    cve_id: string;
    name: string;
    required_action: string;
    short_description: string;
    confidence: string;
  }[];
  ssl_expired: boolean;
  ssl_self_signed: boolean;
  tls_versions: string[];
  evidence: string;
  entity_ids: string[];
  defender_check: string;
  sequence: string[];
  tasks: string[];
};

export type Phase2Person = {
  rank: number;
  full_name: string;
  first_name: string;
  last_name: string;
  email: string;
  phone: string;
  linkedin: string;
  position: string;
  department: string;
  seniority: string;
  type: string;
  source: string;
  confidence: number | null;
  why: string;
  breaches: string[];
  social_profiles?: string[];
  entity_ids: string[];
};

export type Phase2MailPosture = {
  spf: boolean;
  dmarc_policy: string;
  spoofable: boolean;
  providers: string[];
  note: string;
  mailbox_count: number;
};

export type Phase2Dossier = {
  domain: string;
  generated_at: string;
  mode?: InvestigationMode;
  target_label?: string;
  mail_posture: Phase2MailPosture;
  tasks: Phase2Task[];
  services: Phase2Service[];
  people: Phase2Person[];
};

export type InvestigatePayload = {
  mode: InvestigationMode;
  domain?: string;
  emails?: string[];
  usernames?: string[];
  scan_depth?: ScanDepth;
  analyze: string;
};

export type JobSnapshot = {
  job_id: string;
  kind: string;
  status: "queued" | "running" | "completed" | "failed";
  domain: string | null;
  target_label?: string | null;
  mode?: InvestigationMode | null;
  scan_depth?: ScanDepth | null;
  email_seed_count?: number | null;
  username_seed_count?: number | null;
  run_id: string | null;
  analyze: string;
  provider: string | null;
  error: string | null;
  created_at: string;
  finished_at: string | null;
  events: JobEvent[];
};
