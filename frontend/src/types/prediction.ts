// src/types/prediction.ts
export interface ShapReason {
  feature: string;
  shap_value: number;
  impact: "phishing" | "legitimate";
}

export interface ThreatIntel {
  dns_tls?: {
    status: string;
    resolved_ips: string[];
    tls?: {
      valid: boolean;
      issuer?: string;
      days_remaining?: number | null;
    } | null;
  };
  google_safe_browsing?: {
    configured: boolean;
    status: string;
    matches?: string[];
  };
  virustotal?: {
    configured: boolean;
    status: string;
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    undetected?: number;
  };
  external_threat_flagged?: boolean;
}

export interface PredictionResult {
  url?: string;
  prediction: "Phishing" | "Legitimate";
  prediction_class: 0 | 1;
  phishing_probability: number;
  legitimate_probability: number;
  confidence: number;
  threshold?: number;
  inference_ms?: number;
  protocol_security?: string;
  protocol_status?: "secure" | "insecure" | "danger";
  security_advisory?: string;
  reasons: ShapReason[];
  feature_values: Record<string, number>;
  model_source?: string;
  version?: string;
  cached?: boolean;
  cache_age_s?: number;
  threat_intel?: ThreatIntel;
}

export interface BatchItemResult {
  url: string;
  ok: boolean;
  status: number;
  result?: PredictionResult;
  error?: string;
  reason?: string;
}

export interface BatchPredictionResponse {
  count: number;
  phishing_count: number;
  error_count: number;
  results: BatchItemResult[];
}

export interface ScanHistoryItem {
  id: string;
  url: string;
  scannedAt: number;
  result: PredictionResult;
}

export interface AnalyticsTrendPoint {
  bucket: string;
  total: number;
  phishing: number;
  legitimate: number;
}

export interface AnalyticsSummary {
  total_scans: number;
  phishing_detected: number;
  legitimate_detected: number;
  detection_rate_pct: number;
  cache_hits: number;
  cache_misses: number;
  cache_hit_rate_pct: number;
  ssrf_blocked_total: number;
  avg_latency_ms: number;
  feedback_total: number;
  verdict_distribution: Array<{ label: string; count: number }>;
  top_phishing_domains: Array<{ domain: string; count: number }>;
  trends: AnalyticsTrendPoint[];
  recent_flagged: Array<{
    ts: string;
    url: string;
    domain: string;
    confidence: number;
    phishing_probability: number;
    protocol_security?: string;
  }>;
}

export interface ApiError {
  error: string;
  reason?: string;
}
