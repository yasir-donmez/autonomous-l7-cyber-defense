export type TabKey = "overview" | "xai" | "forensics" | "topology";

export interface IPStats {
  ip: string;
  req_count: number;
  auth_fail_count: number;
  unique_endpoints_count?: number;
  error_count?: number;
  total_bytes?: number;
  avg_bytes?: number;
  beaconing_score?: number;
  is_periodic?: boolean;
  raw_cv?: number | null;
  win_req_count?: number;
  win_401?: number;
  win_404?: number;
}

export interface WindowStats {
  timestamp: number;
  window_start?: string;
  window_duration_seconds?: number;
  total_requests: number;
  req_per_sec: number;
  unique_ips: number;
  max_req_per_ip: number;
  error_rate: number;
  auth_fail_rate: number;
  unique_endpoints: number;
  avg_payload_size?: number;
  top_ips: IPStats[];
  endpoints?: Record<string, number>;
}

export interface AgentStepDetail {
  agent: string;
  status: "NORMAL" | "ALERT" | "WARN" | "SUCCESS";
  duration_ms: number;
  summary: string;
  thought?: string;
  is_red_line_rejection?: boolean;
  red_line_reason?: string;
  details: Record<string, unknown>;
}

export interface CycleRecord {
  cycle_id: number;
  timestamp: number;
  formatted_time: string;
  total_duration_ms: number;
  threat_detected: boolean;
  threat_type: string;
  target_ip?: string;
  candidate_action?: string;
  class_probabilities?: Record<string, number>;
  attention_weights?: number[];
  attention_peak_step?: number;
  key_features?: Record<string, number>;
  inference_latency_ms?: number;
  guardrail_checks?: Record<string, unknown>;
  observer_step?: AgentStepDetail;
  diagnostician_step?: AgentStepDetail;
  responder_step?: AgentStepDetail;
  executor_step?: AgentStepDetail;
  red_line_triggered?: boolean;
  red_line_reason?: string;
}

export interface RedLineRejection {
  timestamp: number;
  source: string;
  target: string;
  action: string;
  reason: string;
}

export interface TopologyState {
  services: Record<string, boolean>;
  active_blocks_count: number;
  red_line_rejections?: RedLineRejection[];
}

export interface EventRecord {
  event_id: string;
  timestamp: number;
  threat_type: string;
  target: string;
  action_taken: string;
  status: string;
  ttl_remaining: number;
  reasoning: string;
  details?: Record<string, unknown>;
}

export interface ClassMetrics {
  precision: number;
  recall: number;
  f1_score: number;
  support: number;
}

export interface ScenarioBreakdownItem {
  expected_class: string;
  samples: number;
  correct: number;
  accuracy: number;
}

export interface ModelReport {
  model_name: string;
  class_names: string[];
  device: string;
  seed: number;
  training_time_seconds: number;
  epochs_configured: number;
  epochs_completed: number;
  batch_size: number;
  avg_inference_latency_ms: number;
  train_samples: number;
  val_samples: number;
  test_samples: number;
  test_metrics: {
    accuracy: number;
    macro_precision: number;
    macro_recall: number;
    macro_f1: number;
    fpr_on_legitimate: number;
    per_class: Record<string, ClassMetrics>;
    confusion_matrix: number[][];
  };
  scenario_breakdown: Record<string, ScenarioBreakdownItem>;
}

export interface ClassMeta {
  key: string;
  label: string;
  shortLabel: string;
  mitre: string;
  pillBg: string;
  pillText: string;
  pillBorder: string;
  barColor: string;
  dotColor: string;
}

export const CANONICAL_CLASSES = [
  "NORMAL",
  "FLASH_CROWD",
  "L7_DOS",
  "BRUTE_FORCE",
  "WEB_SCAN",
  "C2_EXFIL",
] as const;

export const CLASS_META: Record<string, ClassMeta> = {
  NORMAL: {
    key: "NORMAL",
    label: "Normal Trafik",
    shortLabel: "NORMAL",
    mitre: "—",
    pillBg: "bg-emerald-50",
    pillText: "text-emerald-700",
    pillBorder: "border-emerald-200",
    barColor: "bg-emerald-500",
    dotColor: "bg-emerald-500",
  },
  FLASH_CROWD: {
    key: "FLASH_CROWD",
    label: "Meşru İzdiham",
    shortLabel: "FLASH_CROWD",
    mitre: "—",
    pillBg: "bg-sky-50",
    pillText: "text-sky-700",
    pillBorder: "border-sky-200",
    barColor: "bg-sky-500",
    dotColor: "bg-sky-500",
  },
  L7_DOS: {
    key: "L7_DOS",
    label: "L7 DoS / Flood",
    shortLabel: "L7_DOS",
    mitre: "T1499.002 / .003",
    pillBg: "bg-rose-50",
    pillText: "text-rose-700",
    pillBorder: "border-rose-200",
    barColor: "bg-rose-500",
    dotColor: "bg-rose-500",
  },
  BRUTE_FORCE: {
    key: "BRUTE_FORCE",
    label: "Brute Force",
    shortLabel: "BRUTE_FORCE",
    mitre: "T1110.001 / .003 / .004",
    pillBg: "bg-amber-50",
    pillText: "text-amber-800",
    pillBorder: "border-amber-200",
    barColor: "bg-amber-500",
    dotColor: "bg-amber-500",
  },
  WEB_SCAN: {
    key: "WEB_SCAN",
    label: "Web Keşif / SQLi",
    shortLabel: "WEB_SCAN",
    mitre: "T1595 / T1190",
    pillBg: "bg-orange-50",
    pillText: "text-orange-700",
    pillBorder: "border-orange-200",
    barColor: "bg-orange-500",
    dotColor: "bg-orange-500",
  },
  C2_EXFIL: {
    key: "C2_EXFIL",
    label: "C2 & Veri Sızdırma",
    shortLabel: "C2_EXFIL",
    mitre: "T1071.001 / T1041",
    pillBg: "bg-violet-50",
    pillText: "text-violet-700",
    pillBorder: "border-violet-200",
    barColor: "bg-violet-600",
    dotColor: "bg-violet-600",
  },
};

export function getClassMeta(name: string): ClassMeta {
  return (
    CLASS_META[name] ?? {
      key: name,
      label: name || "Bilinmiyor",
      shortLabel: name || "UNKNOWN",
      mitre: "—",
      pillBg: "bg-slate-100",
      pillText: "text-slate-700",
      pillBorder: "border-slate-200",
      barColor: "bg-slate-400",
      dotColor: "bg-slate-400",
    }
  );
}

export interface ScenarioDef {
  id: string;
  label: string;
  tool: string;
  description: string;
  isHoldOut?: boolean;
}

export interface ScenarioGroup {
  category: string;
  badgeClass: string;
  scenarios: ScenarioDef[];
}

export const SCENARIO_GROUPS: ScenarioGroup[] = [
  {
    category: "L7 DoS",
    badgeClass: "text-rose-700 bg-rose-50 border-rose-200",
    scenarios: [
      { id: "dos", label: "Tekil HTTP Flood", tool: "Python", description: "Dalgalı GET/POST flood" },
      { id: "ddos", label: "Dağıtık HTTP Flood", tool: "k6", description: "8 IP çoklu kaynak yükü" },
      { id: "slowloris", label: "Slowloris Soket", tool: "slowhttptest", description: "HTTP 408 timeout", isHoldOut: true },
    ],
  },
  {
    category: "Brute Force",
    badgeClass: "text-amber-800 bg-amber-50 border-amber-200",
    scenarios: [
      { id: "bruteforce", label: "Credential Stuffing", tool: "Python", description: "3 kademeli 401 fırtınası" },
      { id: "hydra", label: "Sözlük Saldırısı", tool: "Hydra", description: "Form tabanlı kimlik kırma" },
      { id: "spray", label: "Password Spray", tool: "Python", description: "Low-and-slow parola denemesi", isHoldOut: true },
    ],
  },
  {
    category: "Web Scan",
    badgeClass: "text-orange-700 bg-orange-50 border-orange-200",
    scenarios: [
      { id: "ffuf", label: "Dizin Fuzzing", tool: "ffuf", description: "Gizli dosya ve yedek keşfi" },
      { id: "scan", label: "OWASP Probları", tool: "Python", description: "Traversal, XSS & SQLi" },
      { id: "sqlmap", label: "SQLi Keşif Taraması", tool: "sqlmap", description: "Otomatik SQLi taraması", isHoldOut: true },
    ],
  },
  {
    category: "C2 & Exfil",
    badgeClass: "text-violet-700 bg-violet-50 border-violet-200",
    scenarios: [
      { id: "c2", label: "C2 Beaconing", tool: "Python", description: "0.65–1.15s periyot + /export" },
      { id: "c2_stealth", label: "Gizli C2 (1.6s)", tool: "Python", description: "Seyrek sızdırma", isHoldOut: true },
    ],
  },
  {
    category: "Meşru Trafik",
    badgeClass: "text-sky-700 bg-sky-50 border-sky-200",
    scenarios: [
      { id: "flash_crowd", label: "Kampanya İzdihamı", tool: "Python", description: "35 meşru müşteri (0 engel)" },
    ],
  },
];

export const ACTION_LABELS: Record<string, string> = {
  observe: "Gözlemle (Observe)",
  rate_limit: "Hız Sınırla (Rate Limit)",
  block_at_gateway: "Gateway'de Engelle (Deny)",
  isolate: "İzole Et (Isolate)",
  restart_service: "Servisi Yeniden Başlat",
};
