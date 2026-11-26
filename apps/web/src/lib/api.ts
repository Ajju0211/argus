import { AssessmentDetail, Finding, StatusResponse, CapabilitiesResponse, EvidenceDetail } from "./types";

const BASE_URL = "/api/v1/assessments";

export async function listAssessments(limit = 50): Promise<AssessmentDetail[]> {
  const res = await fetch(`${BASE_URL}?limit=${limit}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to list assessments: ${res.statusText}`);
  return res.json();
}

export async function getAssessment(id: string): Promise<AssessmentDetail> {
  const res = await fetch(`${BASE_URL}/${id}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to get assessment: ${res.statusText}`);
  return res.json();
}

export async function createAssessment(payload: {
  name?: string;
  target?: string | { type: string; value: string };
  ports?: string | number[];
  prompt?: string;
  file_content?: string;
  use_ai?: boolean;
  scope_yaml?: string;
  scope?: string | Record<string, unknown>;
  scope_document?: Record<string, unknown>;
  imported_scope_hash?: string;
  scope_digest?: string;
  require_confirmation?: boolean;
  auto_confirm?: boolean;
  objective?: string | Record<string, unknown>;
  simulation?: boolean;
  auto_start?: boolean;
  max_iterations?: number;
}): Promise<AssessmentDetail> {
  const res = await fetch(BASE_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    let msg: string;
    if (typeof errorData.detail === "string") {
      msg = errorData.detail;
    } else if (Array.isArray(errorData.detail)) {
      msg = errorData.detail.map((d: any) => d.msg || d.message || JSON.stringify(d)).join("; ");
    } else if (typeof errorData.message === "string") {
      msg = errorData.message;
    } else if (typeof errorData.error === "string") {
      msg = errorData.error;
    } else {
      msg = `Failed to create assessment: ${res.statusText || res.status}`;
    }
    throw new Error(msg);
  }
  return res.json();
}

export interface BuiltinSafetyRule {
  target: string;
  rule?: string;
  type: string;
  policy: string;
  description: string;
  label: string;
}

export interface ScopeHostRow {
  host: string;
  ports: number[];
  source: string;
}

export interface ScopeParseResponse {
  is_valid: boolean;
  scope_hash: string | null;
  format_detected: string;
  parsing_confidence: "DETERMINISTIC" | "HEURISTIC" | "AI_ASSISTED" | string;
  read_back: {
    assessment_name: string;
    scope_hash: string;
    parsed_format: string;
    parsing_confidence: string;
    sources?: Record<string, string>;
    summary: {
      authorized_targets: string[];
      allowed_subnets: string[];
      denied_boundaries: string[];
      permitted_ports: number[];
      permitted_actions: string[];
      multi_host_pivoting: boolean;
      sources?: Record<string, string>;
      builtin_safety_rules?: BuiltinSafetyRule[];
      excluded_by_scope?: string[];
      policy_engine_verified?: boolean;
      objective_stated_in_scope?: boolean;
      port_conflict?: boolean;
      port_conflict_message?: string | null;
      form_ports?: number[];
      host_table?: ScopeHostRow[];
      not_treated_as_scope?: string[];
      objective: {
        type: string;
        minimum_proof?: string;
        description?: string;
        requires_operator_upgrade?: boolean;
      };
      budget: {
        max_iterations: number;
        max_duration_minutes: number;
      };
    };
    warnings: string[];
  } | null;
  normalized_yaml: string | null;
  errors: string[];
  warnings: string[];
  host_ports?: Record<string, number[]>;
  not_treated_as_scope?: string[];
  file_type?: string;
  extracted_text?: string | null;
  intake_filename?: string | null;
  intake_declared_type?: string | null;
  intake_size_bytes?: number;
  intake_sha256?: string | null;
  ai_assisted?: boolean;
  ai_model?: string | null;
  ai_notes?: string[];
}

export async function parseScope(
  content: string,
  filename?: string,
  ports?: string,
  target?: string,
  use_ai = true
): Promise<ScopeParseResponse> {
  const res = await fetch("/api/v1/scope/parse", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ file_content: content, filename, ports, target, use_ai }),
  });
  return res.json();
}

export async function interpretScopeWithAI(
  content: string,
  filename?: string,
  ports?: string,
  target?: string
): Promise<ScopeParseResponse> {
  const res = await fetch("/api/v1/scope/interpret", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ file_content: content, filename, ports, target }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok && !data.format_detected) {
    throw new Error(
      data.detail ||
        data.message ||
        `Scope interpretation failed: ${res.statusText || res.status}`
    );
  }
  return data;
}

export async function parseScopeFile(
  file: File,
  use_ai = true,
  ports?: string,
  target?: string
): Promise<ScopeParseResponse> {
  const body = new FormData();
  body.append("file", file, file.name);
  body.append("use_ai", use_ai ? "true" : "false");
  if (ports) body.append("ports", ports);
  if (target) body.append("target", target);
  const res = await fetch("/api/v1/scope/parse", {
    method: "POST",
    body,
  });
  return res.json();
}

export async function interpretScopeFileWithAI(
  file: File,
  ports?: string,
  target?: string
): Promise<ScopeParseResponse> {
  const body = new FormData();
  body.append("file", file, file.name);
  if (ports) body.append("ports", ports);
  if (target) body.append("target", target);
  const res = await fetch("/api/v1/scope/interpret", {
    method: "POST",
    body,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok && !data.format_detected) {
    throw new Error(
      data.detail ||
        data.message ||
        `Scope interpretation failed: ${res.statusText || res.status}`
    );
  }
  return data;
}

export async function startAssessment(id: string): Promise<StatusResponse> {
  const res = await fetch(`${BASE_URL}/${id}/start`, { method: "POST" });
  if (!res.ok) throw new Error(`Failed to start: ${res.statusText}`);
  return res.json();
}

export async function pauseAssessment(id: string): Promise<StatusResponse> {
  const res = await fetch(`${BASE_URL}/${id}/pause`, { method: "POST" });
  if (!res.ok) throw new Error(`Failed to pause: ${res.statusText}`);
  return res.json();
}

export async function resumeAssessment(id: string): Promise<StatusResponse> {
  const res = await fetch(`${BASE_URL}/${id}/resume`, { method: "POST" });
  if (!res.ok) throw new Error(`Failed to resume: ${res.statusText}`);
  return res.json();
}

export async function cancelAssessment(id: string): Promise<StatusResponse> {
  const res = await fetch(`${BASE_URL}/${id}/cancel`, { method: "POST" });
  if (!res.ok) throw new Error(`Failed to cancel: ${res.statusText}`);
  return res.json();
}

export async function deleteAssessment(id: string): Promise<StatusResponse> {
  const res = await fetch(`${BASE_URL}/${id}`, { method: "DELETE" });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to delete assessment: ${res.statusText}`);
  }
  return res.json();
}

export async function getFindings(id: string): Promise<Finding[]> {
  const res = await fetch(`${BASE_URL}/${id}/findings`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to get findings: ${res.statusText}`);
  return res.json();
}

export async function getRawEvidence(assessmentId: string, evidenceId: string): Promise<string> {
  const res = await fetch(`${BASE_URL}/${assessmentId}/evidence/${evidenceId}`, {
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`Failed to download evidence: ${res.statusText}`);
  return res.text();
}

export async function getEvidenceDetail(
  assessmentId: string,
  evidenceId: string
): Promise<EvidenceDetail> {
  try {
    const res = await fetch(`${BASE_URL}/${assessmentId}/evidence/${evidenceId}?meta=true`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    if (!res.ok) {
      const raw = await getRawEvidence(assessmentId, evidenceId);
      return {
        evidence_id: evidenceId,
        assessment_id: assessmentId,
        tool_name: "tool",
        sha256: "",
        content: raw,
      };
    }
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      return await res.json();
    }
    const text = await res.text();
    return {
      evidence_id: evidenceId,
      assessment_id: assessmentId,
      tool_name: res.headers.get("x-argus-tool") || "tool",
      sha256: res.headers.get("x-argus-sha256") || "",
      command_executed: res.headers.get("x-argus-command") || undefined,
      content: text,
    };
  } catch (err: any) {
    const raw = await getRawEvidence(assessmentId, evidenceId);
    return {
      evidence_id: evidenceId,
      assessment_id: assessmentId,
      tool_name: "tool",
      sha256: "",
      content: raw,
    };
  }
}

export async function getReport(id: string, format: "json" | "md" | "html" = "json"): Promise<any> {
  const res = await fetch(`${BASE_URL}/${id}/report?format=${format}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to retrieve report: ${res.statusText}`);
  if (format === "json") return res.json();
  return res.text();
}

export async function getCapabilities(): Promise<CapabilitiesResponse> {
  const res = await fetch("/api/v1/capabilities", { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to get capabilities: ${res.statusText}`);
  return res.json();
}


