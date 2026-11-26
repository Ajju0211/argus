"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Terminal,
  CheckCircle,
  AlertOctagon,
  Radar,
  Crosshair,
  Wrench,
  ShieldCheck,
  FileSearch,
  Activity,
  Brain,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Code,
  Filter,
  MessageSquare,
  Bot,
  Sparkles,
  ShieldAlert,
  Square,
} from "lucide-react";
import { AssessmentEvent } from "@/lib/types";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

interface AuditTimelineProps {
  events: AssessmentEvent[];
  isTerminal?: boolean;
  status?: string;
  target?: string;
  simulation?: boolean;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function targetOf(action?: Record<string, unknown>): string {
  if (!action) return "";
  const host = asString(action.target_host);
  const port = action.target_port;
  if (host && port) return `${host}:${port}`;
  return host || "";
}

function formatArgv(argv: unknown): string {
  if (!argv) return "";
  if (Array.isArray(argv)) {
    return argv
      .map((item) =>
        typeof item === "string"
          ? item
          : typeof item === "object" && item !== null
          ? JSON.stringify(item)
          : String(item)
      )
      .join(" ");
  }
  if (typeof argv === "string") {
    return argv;
  }
  if (typeof argv === "object" && argv !== null) {
    try {
      return Object.entries(argv)
        .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
        .join(" ");
    } catch {
      return JSON.stringify(argv);
    }
  }
  return String(argv);
}

export function AuditTimeline({
  events,
  isTerminal,
  status,
  target,
  simulation,
}: AuditTimelineProps) {
  const safeEvents = useMemo(() => (Array.isArray(events) ? events : []), [events]);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [viewMode, setViewMode] = useState<"chat" | "technical">("chat");
  const [filter, setFilter] = useState<"all" | "reasoning" | "errors">("all");
  const [expandedIds, setExpandedIds] = useState<Set<number | string>>(new Set());

  // Auto-scroll when new events arrive
  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [safeEvents, filter, viewMode]);

  const toggleExpand = (id: number | string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const startMs = useMemo(() => {
    if (safeEvents.length === 0) return null;
    const ms = new Date(safeEvents[0].timestamp).getTime();
    return Number.isFinite(ms) ? ms : null;
  }, [safeEvents]);

  const reasoningCount = useMemo(() => {
    return safeEvents.filter(
      (e) =>
        Boolean(e.data?.rationale || e.data?.last_rationale) ||
        e.eventType === "action_proposed" ||
        e.eventType === "planning_started"
    ).length;
  }, [safeEvents]);

  const errorCount = useMemo(() => {
    return safeEvents.filter(
      (e) =>
        e.eventType === "action_blocked" ||
        e.eventType === "assessment_failed" ||
        e.eventType === "recovery_started" ||
        Boolean(e.data?.error) ||
        Boolean(e.data?.denied_reason) ||
        Boolean(e.data?.failed) ||
        Boolean(e.data?.stop_reason)
    ).length;
  }, [safeEvents]);

  const filteredEvents = useMemo(() => {
    if (filter === "reasoning") {
      return safeEvents.filter(
        (e) =>
          Boolean(e.data?.rationale || e.data?.last_rationale) ||
          e.eventType === "action_proposed" ||
          e.eventType === "planning_started"
      );
    }
    if (filter === "errors") {
      return safeEvents.filter(
        (e) =>
          e.eventType === "action_blocked" ||
          e.eventType === "assessment_failed" ||
          e.eventType === "recovery_started" ||
          Boolean(e.data?.error) ||
          Boolean(e.data?.denied_reason) ||
          Boolean(e.data?.failed) ||
          Boolean(e.data?.stop_reason)
      );
    }
    return safeEvents;
  }, [safeEvents, filter]);

  const chatEvents = useMemo(() => {
    let list = safeEvents.filter((e) => {
      if (e.eventType === "node_transition" || e.eventType === "stream_closed") return false;
      return true;
    });
    if (filter === "reasoning") {
      list = list.filter(
        (e) =>
          Boolean(e.data?.rationale || e.data?.last_rationale) ||
          e.eventType === "action_proposed" ||
          e.eventType === "planning_started"
      );
    } else if (filter === "errors") {
      list = list.filter(
        (e) =>
          e.eventType === "action_blocked" ||
          e.eventType === "assessment_failed" ||
          e.eventType === "recovery_started" ||
          Boolean(e.data?.error) ||
          Boolean(e.data?.denied_reason) ||
          Boolean(e.data?.failed) ||
          Boolean(e.data?.stop_reason)
      );
    }
    return list;
  }, [safeEvents, filter]);

  const getEventIcon = (type: string, data?: Record<string, unknown>) => {
    if (data?.failed || data?.error || data?.denied_reason) {
      return <AlertOctagon className="h-3.5 w-3.5 text-rose-500" />;
    }
    switch (type) {
      case "assessment_created":
      case "scope_validated":
      case "action_approved":
      case "assessment_resumed":
      case "assessment_completed":
      case "tool_completed":
        return <CheckCircle className="h-3.5 w-3.5 text-emerald-500" />;
      case "action_blocked":
      case "assessment_failed":
      case "tool_failed":
        return <AlertOctagon className="h-3.5 w-3.5 text-rose-500" />;
      case "cancel_requested":
        return <Square className="h-3.5 w-3.5 text-rose-500 fill-current" />;
      case "recon_started":
      case "recon_completed":
        return <Radar className="h-3.5 w-3.5 text-blue-400" />;
      case "observation_discovered":
      case "service_discovered":
        return <Crosshair className="h-3.5 w-3.5 text-cyan-400" />;
      case "assessment_queued":
      case "assessment_requeued":
        return <Activity className="h-3.5 w-3.5 text-sky-400" />;
      case "planning_started":
      case "replan":
      case "diagnosis":
        return <Brain className="h-3.5 w-3.5 text-violet-400" />;
      case "research_intel":
        return <FileSearch className="h-3.5 w-3.5 text-sky-400" />;
      case "action_proposed":
        return <Crosshair className="h-3.5 w-3.5 text-violet-400" />;
      case "tool_started":
        return <Wrench className="h-3.5 w-3.5 text-amber-400" />;
      case "tool_output":
        return <CheckCircle className="h-3.5 w-3.5 text-emerald-500" />;
      case "finding_verified":
      case "finding_confirmed":
        return <ShieldCheck className="h-3.5 w-3.5 text-rose-500" />;
      case "finding_rejected":
        return <AlertOctagon className="h-3.5 w-3.5 text-amber-500" />;
      case "verification_layer":
        return <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />;
      case "verification_started":
      case "completion_check":
        return <FileSearch className="h-3.5 w-3.5 text-violet-400" />;
      case "recovery_started":
        return <Activity className="h-3.5 w-3.5 text-amber-500" />;
      case "langfuse_trace_linked":
        return <Activity className="h-3.5 w-3.5 text-emerald-400" />;
      case "policy_gate":
        return <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground/60" />;
      case "report_generated":
        return <FileSearch className="h-3.5 w-3.5 text-foreground/70" />;
      default:
        return <Terminal className="h-3.5 w-3.5 text-muted-foreground/60" />;
    }
  };

  const getEventLabel = (evt: AssessmentEvent) => {
    const data = evt.data || {};
    const action = data.action as Record<string, unknown> | undefined;
    const finding = data.finding as Record<string, unknown> | undefined;
    switch (evt.eventType) {
      case "assessment_created":
        return "Assessment initialized and validated against scope boundaries";
      case "assessment_started":
        return `Assessment execution started in ${data.simulation ? "simulated" : "live"} mode`;
      case "scope_validated":
        return "Scope certified: target allowed, zero out-of-scope packet guarantee locked";
      case "recon_started":
        return `Running service discovery against ${asString((data.target as Record<string, unknown>)?.value) || "the target"}`;
      case "recon_completed":
        return `Reconnaissance finished. Discovered ${
          Array.isArray(data.assets) ? data.assets.length : 0
        } assets and ${
          Array.isArray(data.services) ? data.services.length : 0
        } open services`;
      case "assessment_queued":
        return `Assessment queued for durable background execution${
          data.position ? ` (position #${String(data.position)})` : ""
        }`;
      case "assessment_requeued":
        return "Background worker interrupted — assessment re-queued from its last checkpoint";
      case "observation_discovered": {
        const observedUrl =
          asString(data.url) || asString(data.target) || "endpoint";
        const observedType = asString(data.observation_type) || "observation";
        return `Discovered ${observedType}: ${observedUrl}${
          data.port ? `:${String(data.port)}` : ""
        }${asString(data.name) ? ` (${asString(data.name)})` : ""}`;
      }
      case "service_discovered":
        return `Service discovered: ${asString(data.host) || "host"}:${String(
          data.port ?? "?",
        )} ${asString(data.service) || ""} ${
          asString(data.product) || ""
        } ${asString(data.version) || ""}`.trim();
      case "planning_started":
        return "LangGraph Planner analyzing observations and formulating next action hypothesis";
      case "research_intel": {
        const qText = asString(data.query) || "service vulnerability";
        const srcLen = Array.isArray(data.sources) ? data.sources.length : 0;
        return `Tavily Threat Intel: Correlated ${srcLen} source(s) for query "${qText}"`;
      }
      case "action_proposed":
        return `AI Planner formulated strategic step: ${asString(action?.tool_name) || asString(data.tool_name) || "action"}${
          targetOf(action) ? ` on ${targetOf(action)}` : ""
        }`;
      case "action_approved":
        return `Policy Firewall: APPROVED ${asString(action?.tool_name) || "action"} (within authorized bounds)`;
      case "action_blocked":
        return `Policy Firewall: BLOCKED ${asString(action?.tool_name) || "action"} — ${asString(data.denied_reason) || "out of scope"}`;
      case "tool_started": {
        const argvStr = formatArgv(data.argv);
        return `Executing ${asString(action?.tool_name) || "tool"}${
          targetOf(action) ? ` on ${targetOf(action)}` : ""
        }${argvStr ? ` [${argvStr}]` : ""}${data.timeout ? ` (timeout ${data.timeout}s)` : ""}`;
      }
      case "tool_completed":
      case "tool_output":
        return data.failed
          ? `Tool execution failed (${asString(data.failure_type) || "non-zero exit"})`
          : `Tool completed: ${asString(action?.tool_name) || "scan"}${data.exit_code !== undefined ? ` [exit ${data.exit_code}]` : ""}${data.duration_seconds !== undefined ? ` in ${data.duration_seconds}s` : ""} — observations extracted`;
      case "tool_failed":
        return `Tool failed: ${asString(action?.tool_name) || "tool"} - ${asString(data.error) || asString(data.reason) || "Execution error"}`;
      case "verification_started":
        return "Verifying observations and computing SHA-256 evidence digests in Evidence Vault";
      case "verification_layer":
        return `Verification Layer [${asString(data.layer) || "check"}]: ${data.passed ? "PASSED" : "FAILED"} - ${asString(data.detail) || ""}`;
      case "finding_confirmed":
        return `FINDING CONFIRMED: ${asString(data.title) || asString(finding?.title) || "Vulnerability Verified"}${data.cvss ? ` [CVSS ${data.cvss}]` : ""}`;
      case "finding_rejected":
        return `Finding Rejected: ${asString(data.title) || asString(finding?.title) || "Candidate"} - ${asString(data.reason) || asString(data.failing_check) || "Validation failed"}`;
      case "replan":
      case "diagnosis":
        return `Adaptive Replanning: ${asString(data.diagnosis) || asString(data.reason) || "Diagnosis"}`;
      case "recovery_started":
        return `Adaptive recovery engaged: ${asString(data.failure_type) || asString(data.message) || "selecting fallback strategy"}`;
      case "finding_verified":
        return `VERIFIED VULNERABILITY: ${asString(finding?.title) || "CVE identified"}${
          asString(finding?.severity) ? ` [${asString(finding?.severity)}]` : ""
        }`;
      case "completion_check":
        return data.is_completed
          ? `Objective check satisfied: ${asString(data.outcome) || "SUCCESS"}`
          : "Objective check: active verification in progress, continuing loop";
      case "node_transition":
        return `Pipeline node transition: [${evt.node || asString(data.node) || "step"}]`;
      case "cancel_requested":
        return "Cancellation requested by operator; active tool processes terminated";
      case "assessment_paused":
        return "Assessment execution paused by operator";
      case "assessment_resumed":
        return "Assessment execution resumed";
      case "report_generated":
        return "Cryptographic executive PDF audit report compiled & signed";
      case "assessment_completed":
        return `Assessment finished: ${asString(data.outcome) || "COMPLETED"}`;
      case "langfuse_trace_linked":
        return `Langfuse observability trace linked (Trace ID: ${asString(data.langfuse_trace_id) || "active"})`;
      case "assessment_failed":
        return `Assessment terminated with error: ${asString(data.error) || asString(data.stop_reason) || "Execution halted"}`;
      case "stream_closed":
        return "Telemetry stream closed";
      default:
        return evt.message || evt.eventType;
    }
  };

  const getChatConfig = (evt: AssessmentEvent) => {
    const data = evt.data || {};
    const action = data.action as Record<string, unknown> | undefined;
    const finding = data.finding as Record<string, unknown> | undefined;
    const rationale = asString(data.rationale) || asString(data.last_rationale);

    switch (evt.eventType) {
      case "assessment_created":
      case "scope_validated":
        return {
          role: "Scope Engine",
          badge: "Scope Ingestion",
          badgeColor: "border-emerald-500/30 text-emerald-400 bg-emerald-500/10",
          Icon: ShieldCheck,
          iconColor: "text-emerald-500",
          avatarBg: "bg-emerald-500/15",
          bubbleBg: "bg-card border-border/70",
          text: `Target scope validated against SEC-01 fail-closed rules. Target '${target || "authorized host"}' registered with zero out-of-scope packet guarantee.`,
        };
      case "observation_discovered":
      case "service_discovered": {
        const observedUrl =
          asString(data.url) ||
          asString(data.link) ||
          asString(data.target) ||
          "endpoint";
        const severity = asString(data.severity);
        return {
          role: "Discovery Engine",
          badge: asString(data.observation_type) || "Endpoint",
          badgeColor: "border-cyan-500/30 text-cyan-400 bg-cyan-500/10",
          Icon: Crosshair,
          iconColor: "text-cyan-400",
          avatarBg: "bg-cyan-500/15",
          bubbleBg: "bg-card border-border/70",
          text: `Live endpoint discovered: ${observedUrl}${
            data.port ? `:${String(data.port)}` : ""
          }${asString(data.service) ? ` (${asString(data.service)})` : ""}${
            severity ? ` — severity hint ${severity}` : ""
          }. Raw output anchored in the Evidence Vault.`,
        };
      }
      case "assessment_queued":
      case "assessment_requeued":
        return {
          role: "Queue Controller",
          badge: "Background Run",
          badgeColor: "border-sky-500/30 text-sky-400 bg-sky-500/10",
          Icon: Activity,
          iconColor: "text-sky-400",
          avatarBg: "bg-sky-500/15",
          bubbleBg: "bg-card border-border/70",
          text:
            evt.eventType === "assessment_requeued"
              ? "The background worker was interrupted. The assessment has been re-queued and will resume from its last checkpoint."
              : "Assessment accepted by the durable queue. Execution continues even if you leave this page.",
        };
      case "recon_started":
        return {
          role: "Reconnaissance Engine",
          badge: "Network Recon",
          badgeColor: "border-blue-500/30 text-blue-400 bg-blue-500/10",
          Icon: Radar,
          iconColor: "text-blue-400",
          avatarBg: "bg-blue-500/15",
          bubbleBg: "bg-card border-border/70",
          text: `Initiating active port and service reconnaissance against ${target || "target"}...`,
        };
      case "recon_completed": {
        const assetsCount = Array.isArray(data.assets) ? data.assets.length : 1;
        const servicesCount = Array.isArray(data.services) ? data.services.length : 0;
        return {
          role: "Reconnaissance Engine",
          badge: "Recon Complete",
          badgeColor: "border-blue-500/30 text-blue-400 bg-blue-500/10",
          Icon: Radar,
          iconColor: "text-blue-400",
          avatarBg: "bg-blue-500/15",
          bubbleBg: "bg-card border-border/70",
          text: `Reconnaissance complete: Identified ${assetsCount} host and ${servicesCount} open network service(s). Passing discovered attack surface to AI Planner.`,
        };
      }
      case "research_intel": {
        const queryText = asString(data.query) || "service vulnerability";
        const sourcesList = Array.isArray(data.sources)
          ? (data.sources as Array<{ url?: string; title?: string }>)
          : [];
        const iterText = data.iteration ? ` (Iteration ${data.iteration})` : "";
        return {
          role: "Threat Intelligence (Tavily)",
          badge: "CVE Research",
          badgeColor: "border-sky-500/30 text-sky-400 bg-sky-500/10",
          Icon: FileSearch,
          iconColor: "text-sky-400",
          avatarBg: "bg-sky-500/15",
          bubbleBg: "bg-card border-border/70",
          text: `Retrieved external threat intelligence${iterText} for: "${queryText}". Correlated ${sourcesList.length} authoritative security source(s).`,
          sources: sourcesList,
        };
      }
      case "action_proposed":
      case "planning_started":
        return {
          role: "Autonomous Planner",
          badge: "Strategic Plan",
          badgeColor: "border-violet-500/30 text-violet-400 bg-violet-500/10",
          Icon: Brain,
          iconColor: "text-violet-400",
          avatarBg: "bg-violet-500/15",
          bubbleBg: "bg-card border-border/70",
          text: rationale || `Formulating strategic next step using registered security tools. Proposing ${asString(action?.tool_name) || "tool probe"}.`,
          action,
        };
      case "action_approved":
        return {
          role: "Policy Firewall",
          badge: "SEC-01 Pass",
          badgeColor: "border-emerald-500/30 text-emerald-400 bg-emerald-500/10",
          Icon: ShieldCheck,
          iconColor: "text-emerald-400",
          avatarBg: "bg-emerald-500/15",
          bubbleBg: "bg-muted/30 border-border/50",
          text: `Approved action '${asString(action?.tool_name) || "probe"}'. Target verified within permitted boundary and rate limits enforced.`,
        };
      case "action_blocked":
        return {
          role: "Policy Firewall",
          badge: "SEC-01 Blocked",
          badgeColor: "border-rose-500/30 text-rose-400 bg-rose-500/10",
          Icon: AlertOctagon,
          iconColor: "text-rose-500",
          avatarBg: "bg-rose-500/15",
          bubbleBg: "bg-rose-500/5 border-rose-500/30",
          text: `BLOCKED: Proposed action violated safety boundary. ${asString(data.denied_reason) || "Target or port is not permitted."}`,
        };
      case "tool_started":
        return {
          role: "Tool Execution",
          badge: "Tool Probe",
          badgeColor: "border-amber-500/30 text-amber-400 bg-amber-500/10",
          Icon: Wrench,
          iconColor: "text-amber-400",
          avatarBg: "bg-amber-500/15",
          bubbleBg: "bg-muted/30 border-border/50",
          text: `Executing ${asString(action?.tool_name) || "tool"} probe against ${targetOf(action) || target || "target"}...`,
        };
      case "tool_completed":
      case "tool_output":
        return {
          role: "Tool Execution",
          badge: "Completed",
          badgeColor: data.failed ? "border-rose-500/30 text-rose-400 bg-rose-500/10" : "border-border text-muted-foreground",
          Icon: data.failed ? AlertOctagon : CheckCircle,
          iconColor: data.failed ? "text-rose-500" : "text-emerald-500",
          avatarBg: data.failed ? "bg-rose-500/15" : "bg-muted/40",
          bubbleBg: data.failed ? "bg-rose-500/5 border-rose-500/20" : "bg-muted/20 border-border/40",
          text: data.failed
            ? `Tool returned error: ${asString(data.failure_type) || "Execution halted."} Engaging adaptive recovery.`
            : `Tool execution finished${data.exit_code !== undefined ? ` [exit ${data.exit_code}]` : ""}${data.duration_seconds !== undefined ? ` in ${data.duration_seconds}s` : ""}. Observations collected and stored in Evidence Vault.`,
        };
      case "tool_failed":
        return {
          role: "Tool Execution",
          badge: "Tool Failed",
          badgeColor: "border-rose-500/30 text-rose-400 bg-rose-500/10",
          Icon: AlertOctagon,
          iconColor: "text-rose-500",
          avatarBg: "bg-rose-500/15",
          bubbleBg: "bg-rose-500/5 border-rose-500/20",
          text: `Tool failed: ${asString(data.error) || asString(data.reason) || "Execution error"}. Initiating recovery policy.`,
        };
      case "verification_layer":
        const passedCheck = Boolean(data.passed);
        return {
          role: "Evidence Verifier",
          badge: `Layer: ${asString(data.layer) || "Verification"}`,
          badgeColor: passedCheck ? "border-cyan-500/30 text-cyan-400 bg-cyan-500/10" : "border-rose-500/30 text-rose-400 bg-rose-500/10",
          Icon: ShieldCheck,
          iconColor: passedCheck ? "text-cyan-400" : "text-rose-400",
          avatarBg: "bg-cyan-500/15",
          bubbleBg: "bg-muted/30 border-border/50",
          text: `Verification Check [${asString(data.layer) || "layer"}]: ${passedCheck ? "PASSED" : "FAILED"}. ${asString(data.detail) || ""}`,
        };
      case "finding_confirmed":
        return {
          role: "Evidence Verifier",
          badge: "Confirmed Finding",
          badgeColor: "border-rose-500/40 text-rose-400 bg-rose-500/10",
          Icon: Sparkles,
          iconColor: "text-rose-400",
          avatarBg: "bg-rose-500/15",
          bubbleBg: "bg-rose-500/10 border-rose-500/30",
          text: `Vulnerability Verified: ${asString(data.title) || asString(finding?.title) || "Security Finding"}${data.cvss ? ` [CVSS ${data.cvss}]` : ""}. Passed multi-tier cryptographic and deterministic checks.`,
          finding: (finding || data) as Record<string, unknown>,
        };
      case "finding_rejected":
        return {
          role: "Evidence Verifier",
          badge: "Finding Rejected",
          badgeColor: "border-amber-500/40 text-amber-400 bg-amber-500/10",
          Icon: AlertOctagon,
          iconColor: "text-amber-400",
          avatarBg: "bg-amber-500/15",
          bubbleBg: "bg-amber-500/10 border-amber-500/30",
          text: `Rejected Candidate: ${asString(data.title) || "Potential finding"} rejected. Reason: ${asString(data.reason) || asString(data.failing_check) || "Failed verification"}.`,
        };
      case "replan":
      case "diagnosis":
        return {
          role: "Autonomous Planner",
          badge: "Replan & Diagnose",
          badgeColor: "border-amber-500/30 text-amber-400 bg-amber-500/10",
          Icon: Brain,
          iconColor: "text-amber-400",
          avatarBg: "bg-amber-500/15",
          bubbleBg: "bg-muted/30 border-border/50",
          text: `Planner Diagnosis: ${asString(data.diagnosis) || asString(data.reason) || "Recovery triggered"}. Adjusting candidate: ${asString(data.new_candidate) || asString(data.next_action) || "Selecting next tool"}.`,
        };
      case "finding_verified":
        return {
          role: "Evidence Verifier",
          badge: "Confirmed Finding",
          badgeColor: "border-rose-500/40 text-rose-400 bg-rose-500/10",
          Icon: Sparkles,
          iconColor: "text-rose-400",
          avatarBg: "bg-rose-500/15",
          bubbleBg: "bg-rose-500/10 border-rose-500/30",
          text: `Vulnerability Verified: ${asString(finding?.title) || "Security Finding"}. Cryptographic evidence hash anchored in vault.`,
          finding,
        };
      case "completion_check":
        return {
          role: "Assessment Controller",
          badge: "Goal Check",
          badgeColor: "border-border text-muted-foreground",
          Icon: CheckCircle,
          iconColor: "text-muted-foreground",
          avatarBg: "bg-muted/40",
          bubbleBg: "bg-muted/20 border-border/40",
          text: data.is_completed
            ? "Objective satisfied! All planned multi-vector audits complete. Compiling final deliverable report."
            : "Multi-vector audit ongoing. Proceeding to evaluate next attack vector...",
        };
      case "report_generated":
      case "assessment_completed":
        return {
          role: "Deliverable Engine",
          badge: "Deliverable Ready",
          badgeColor: "border-emerald-500/40 text-emerald-400 bg-emerald-500/10",
          Icon: CheckCircle,
          iconColor: "text-emerald-500",
          avatarBg: "bg-emerald-500/15",
          bubbleBg: "bg-emerald-500/10 border-emerald-500/30",
          text: `Autonomous penetration test successfully concluded (${asString(data.outcome) || "SUCCESS"}). Complete evidence-backed executive PDF audit report compiled.`,
        };
      case "langfuse_trace_linked": {
        const lfTraceId = asString(data.langfuse_trace_id);
        const lfSessionId = asString(data.langfuse_session_id);
        const lfUrl =
          asString(data.langfuse_url) ||
          (lfTraceId ? `https://us.cloud.langfuse.com/project/traces/${lfTraceId}` : undefined);
        return {
          role: "Langfuse Telemetry",
          badge: "Trace Linked",
          badgeColor: "border-emerald-500/40 text-emerald-400 bg-emerald-500/10",
          Icon: Activity,
          iconColor: "text-emerald-400",
          avatarBg: "bg-emerald-500/15",
          bubbleBg: "bg-card border-emerald-500/30",
          text: `Langfuse observability active. Trace ID: ${lfTraceId || "—"} · Session ID: ${lfSessionId || "—"}. Telemetry, model reasoning, and tool calls are tracked live in Langfuse Cloud.`,
          langfuseTraceId: lfTraceId,
          langfuseSessionId: lfSessionId,
          langfuseUrl: lfUrl,
        };
      }
      case "assessment_failed":
        return {
          role: "Safety Guard",
          badge: "Fail-Closed",
          badgeColor: "border-rose-500/40 text-rose-400 bg-rose-500/10",
          Icon: AlertOctagon,
          iconColor: "text-rose-500",
          avatarBg: "bg-rose-500/20",
          bubbleBg: "bg-rose-500/10 border-rose-500/30",
          text: `Assessment halted safely without fabricating findings: ${asString(data.error) || asString(data.stop_reason) || "Execution halted under safety boundary."}`,
        };
      default:
        return {
          role: "ARGUS Agent",
          badge: "Event",
          badgeColor: "border-border text-muted-foreground",
          Icon: Bot,
          iconColor: "text-muted-foreground",
          avatarBg: "bg-muted/30",
          bubbleBg: "bg-muted/20 border-border/40",
          text: getEventLabel(evt),
        };
    }
  };

  return (
    <Card className="flex flex-col h-[680px] border-border/80 bg-card shadow-sm rounded-xl overflow-hidden">
      <CardHeader className="border-b border-border/60 py-3.5 px-4 sm:px-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-muted/20">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-emerald-500" />
          <CardTitle className="text-xs font-semibold tracking-tight uppercase text-foreground">
            Autonomous Mission Feed
          </CardTitle>
          {simulation ? (
            <Badge
              variant="outline"
              className="text-[10px] font-mono font-medium text-amber-400 border-amber-500/30 bg-amber-500/10 px-2 py-0"
            >
              SIMULATION
            </Badge>
          ) : (
            <Badge
              variant="outline"
              className="text-[10px] font-mono font-medium text-emerald-400 border-emerald-500/30 bg-emerald-500/10 px-2 py-0"
            >
              LIVE
            </Badge>
          )}
          <Badge variant="outline" className="text-[10px] font-mono text-muted-foreground border-border/60 px-2 py-0">
            {events.length} Events
          </Badge>
        </div>

        {/* View Mode & Filter Controls */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Executive Dialogue vs Technical Raw Switch */}
          <div className="flex items-center rounded-lg border border-border/70 bg-background/80 p-0.5 text-xs font-sans shadow-2xs">
            <button
              type="button"
              onClick={() => setViewMode("chat")}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-[11px] font-medium transition-all ${
                viewMode === "chat"
                  ? "bg-muted text-foreground font-semibold shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Bot className="h-3.5 w-3.5 text-primary" />
              Briefing
            </button>
            <button
              type="button"
              onClick={() => setViewMode("technical")}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-[11px] font-medium transition-all ${
                viewMode === "technical"
                  ? "bg-muted text-foreground font-semibold shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Terminal className="h-3.5 w-3.5 text-muted-foreground" />
              Technical
            </button>
          </div>

          {/* Unified Filter Pills (Active in both views) */}
          <div className="flex items-center gap-1 text-[11px] font-mono">
            <button
              type="button"
              onClick={() => setFilter("all")}
              className={`px-2 py-0.5 rounded-md text-[10px] transition-colors ${
                filter === "all"
                  ? "bg-muted text-foreground font-semibold border border-border"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              All
            </button>
            <button
              type="button"
              onClick={() => setFilter("reasoning")}
              className={`px-2 py-0.5 rounded-md text-[10px] flex items-center gap-1 transition-colors ${
                filter === "reasoning"
                  ? "bg-blue-500/20 text-blue-400 font-semibold border border-blue-500/30"
                  : "text-muted-foreground hover:text-foreground"
              }`}
              title="Filter AI Reasoning"
            >
              <Brain className="h-3 w-3" />
              <span>{reasoningCount}</span>
            </button>
            <button
              type="button"
              onClick={() => setFilter("errors")}
              className={`px-2 py-0.5 rounded-md text-[10px] flex items-center gap-1 transition-colors ${
                filter === "errors"
                  ? "bg-rose-500/20 text-rose-400 font-semibold border border-rose-500/30"
                  : "text-muted-foreground hover:text-foreground"
              }`}
              title="Filter Errors & Guardrails"
            >
              <AlertTriangle className="h-3 w-3" />
              <span>{errorCount}</span>
            </button>
          </div>
        </div>
      </CardHeader>

      <CardContent
        ref={scrollRef}
        className="flex-1 overflow-y-auto p-4 space-y-3 font-sans text-xs custom-scrollbar"
      >
        {events.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-muted-foreground space-y-2">
            <Terminal className="h-6 w-6 opacity-30" />
            <p className="text-xs">Connecting to assessment telemetry stream...</p>
          </div>
        ) : viewMode === "chat" ? (
          /* ==================================================== */
          /* CHATBOT-STYLE AGENT DIALOGUE FEED                    */
          /* ==================================================== */
          <div className="space-y-3">
            {chatEvents.map((evt, idx) => {
              const cfg = getChatConfig(evt);
              const Icon = cfg.Icon;
              const data = evt.data || {};
              const rationaleText = asString(data.rationale) || asString(data.last_rationale);
              const action = cfg.action;
              const finding = cfg.finding;

              return (
                <div key={`${evt.id}-${idx}`} className="flex items-start gap-2.5 animate-in fade-in">
                  <div className={`p-1.5 rounded-full shrink-0 mt-0.5 ${cfg.avatarBg}`}>
                    <Icon className={`h-4 w-4 ${cfg.iconColor}`} />
                  </div>

                  <div className={`rounded-xl border p-3 space-y-2 flex-1 max-w-[95%] shadow-sm ${cfg.bubbleBg}`}>
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-xs text-foreground">{cfg.role}</span>
                        <Badge variant="outline" className={`text-[9px] font-mono uppercase ${cfg.badgeColor}`}>
                          {cfg.badge}
                        </Badge>
                      </div>
                      <span className="text-[10px] text-muted-foreground font-mono">
                        {new Date(evt.timestamp).toLocaleTimeString()}
                      </span>
                    </div>

                    <p className="text-xs text-foreground/90 font-sans leading-relaxed">
                      {cfg.text}
                    </p>

                    {/* Agent Rationale Speech Bubble */}
                    {rationaleText && cfg.role === "Autonomous Planner" && (
                      <div className="rounded-lg bg-violet-500/10 border border-violet-500/20 p-2.5 space-y-1 font-sans">
                        <div className="flex items-center gap-1 text-[11px] font-semibold text-violet-400">
                          <Brain className="h-3 w-3" />
                          Planner Strategic Hypothesis:
                        </div>
                        <p className="text-xs text-foreground/90 leading-relaxed italic border-l-2 border-violet-500/40 pl-2.5">
                          "{rationaleText}"
                        </p>
                      </div>
                    )}

                    {/* Action Card Pill */}
                    {action && (
                      <div className="flex items-center gap-2 text-[11px] font-mono bg-background/60 p-1.5 rounded border border-border/50 text-foreground">
                        <Wrench className="h-3 w-3 text-amber-500 shrink-0" />
                        <span className="text-muted-foreground">tool:</span>
                        <span className="font-semibold text-foreground">{asString(action.tool_name)}</span>
                        {action.target_host ? (
                          <>
                            <span className="text-muted-foreground">target:</span>
                            <span className="text-foreground">{String(action.target_host)}:{String(action.target_port || 80)}</span>
                          </>
                        ) : null}
                      </div>
                    )}

                    {/* Threat Intelligence Sources (Item 6) */}
                    {Array.isArray((cfg as any).sources) && ((cfg as any).sources as Array<{ url?: string; title?: string }>).length > 0 && (
                      <div className="rounded-lg bg-sky-500/10 border border-sky-500/20 p-2.5 space-y-1.5 font-sans">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-sky-400 font-mono">
                          <FileSearch className="h-3 w-3" />
                          Correlated Advisory Sources:
                        </div>
                        <div className="space-y-1">
                          {((cfg as any).sources as Array<{ url?: string; title?: string }>).map((srcItem, sIdx) => (
                            <div key={sIdx} className="flex items-center gap-1.5 font-mono text-[11px] truncate">
                              <span className="text-sky-500">•</span>
                              {srcItem.url ? (
                                <a
                                  href={srcItem.url}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-sky-400 hover:underline truncate"
                                >
                                  {srcItem.title || srcItem.url}
                                </a>
                              ) : (
                                <span className="text-muted-foreground truncate">{srcItem.title || "Advisory"}</span>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Finding Verification Highlight Card */}
                    {finding && (
                      <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-2.5 space-y-1.5 font-sans">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-xs text-foreground flex items-center gap-1.5">
                            <Sparkles className="h-3.5 w-3.5 text-rose-500 shrink-0" />
                            {asString(finding.title)}
                          </span>
                          <Badge className="bg-rose-500/20 text-rose-400 border-rose-500/30 text-[9px] font-mono shrink-0">
                            {asString(finding.severity) || "CRITICAL"}
                          </Badge>
                        </div>
                        {asString(finding.description) && (
                          <p className="text-[11px] text-muted-foreground leading-relaxed">
                            {asString(finding.description)}
                          </p>
                        )}
                        {asString(finding.reproduction_steps) && (
                          <div className="text-[10px] bg-background/80 p-2 rounded border border-border/50 font-mono text-foreground overflow-x-auto">
                            {asString(finding.reproduction_steps)}
                          </div>
                        )}
                      </div>
                    )}

                    {/* Langfuse Telemetry Highlight Card */}
                    {(cfg as any).langfuseTraceId && (
                      <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-2.5 space-y-1.5 font-mono text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[11px] text-emerald-400 flex items-center gap-1.5">
                            <Activity className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                            Langfuse Live Observability
                          </span>
                          {(cfg as any).langfuseUrl && (
                            <a
                              href={(cfg as any).langfuseUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline"
                            >
                              <span>Open Cloud Trace ↗</span>
                            </a>
                          )}
                        </div>
                        <div className="text-[10px] text-muted-foreground flex flex-wrap gap-x-3 gap-y-1">
                          <span>
                            Trace ID: <b className="text-foreground">{(cfg as any).langfuseTraceId}</b>
                          </span>
                          {(cfg as any).langfuseSessionId && (
                            <span>
                              Session ID: <b className="text-foreground">{(cfg as any).langfuseSessionId}</b>
                            </span>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}

            {/* Active Analysis / Loop Progress Indicator */}
            {!isTerminal && (
              <div className="flex items-center gap-2.5 p-3 rounded-xl border border-dashed border-primary/30 bg-primary/5 text-xs text-foreground animate-pulse">
                <Brain className="h-4 w-4 text-primary animate-spin shrink-0" />
                <span className="font-medium">
                  ARGUS is analyzing target responses and formulating the next autonomous attack step...
                </span>
              </div>
            )}
          </div>
        ) : (
          /* ==================================================== */
          /* TECHNICAL RAW AUDIT LOG VIEW                         */
          /* ==================================================== */
          <div className="space-y-2.5 font-mono text-xs">
            {filteredEvents.map((evt, idx) => {
              const eventMs = new Date(evt.timestamp).getTime();
              const elapsed =
                startMs !== null && Number.isFinite(eventMs)
                  ? Math.max(0, Math.round((eventMs - startMs) / 1000))
                  : null;
              const data = evt.data || {};
              const isExpanded = expandedIds.has(evt.id);
              const rationaleText = asString(data.rationale) || asString(data.last_rationale);
              const hasRationale = Boolean(rationaleText);
              const hasError = Boolean(
                data.error ||
                  data.denied_reason ||
                  data.failure_type ||
                  data.failed ||
                  data.stop_reason ||
                  evt.eventType === "action_blocked" ||
                  evt.eventType === "assessment_failed"
              );

              return (
                <div
                  key={`${evt.id}-${idx}`}
                  className={`rounded-lg border transition-colors p-2.5 space-y-2 ${
                    hasError
                      ? "border-rose-500/40 bg-rose-500/5"
                      : hasRationale
                      ? "border-blue-500/30 bg-blue-500/5"
                      : "border-border/50 hover:bg-muted/30"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="shrink-0">{getEventIcon(evt.eventType, data)}</span>
                      <span className="text-[11px] font-semibold text-foreground truncate">
                        {evt.eventType.replace(/_/g, " ").toUpperCase()}
                        {evt.node ? (
                          <span className="ml-1.5 text-[10px] font-mono text-muted-foreground font-normal">
                            [{evt.node}]
                          </span>
                        ) : null}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 shrink-0 text-[10px] text-muted-foreground font-mono">
                      <span>{elapsed !== null ? `+${elapsed}s` : ""}</span>
                      <span>{new Date(evt.timestamp).toLocaleTimeString()}</span>
                      <button
                        type="button"
                        onClick={() => toggleExpand(evt.id)}
                        className="p-1 hover:text-foreground transition-colors"
                        title="Inspect event details"
                      >
                        {isExpanded ? (
                          <ChevronDown className="h-3 w-3 text-muted-foreground" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-muted-foreground" />
                        )}
                      </button>
                    </div>
                  </div>

                  <p className="text-xs text-foreground/90 leading-relaxed font-sans">
                    {getEventLabel(evt)}
                  </p>

                  {hasRationale && (
                    <div className="rounded-md border border-blue-500/30 bg-blue-500/10 p-2.5 space-y-1 font-sans">
                      <div className="flex items-center gap-1.5 text-[11px] font-semibold text-blue-400">
                        <Brain className="h-3.5 w-3.5" />
                        Agent Thought & Reasoning:
                      </div>
                      <p className="text-xs text-foreground leading-relaxed whitespace-pre-wrap pl-5 border-l-2 border-blue-500/40">
                        "{rationaleText}"
                      </p>
                    </div>
                  )}

                  {hasError && (
                    <div className="rounded-md border border-rose-500/30 bg-rose-500/10 p-2.5 space-y-1 font-sans">
                      <div className="flex items-center gap-1.5 text-[11px] font-semibold text-rose-400">
                        <AlertOctagon className="h-3.5 w-3.5" />
                        Why This Failed / Was Blocked:
                      </div>
                      <p className="text-xs text-rose-200 leading-relaxed font-mono pl-5">
                        {String(data.denied_reason || data.error || data.stop_reason || data.failure_type || "Tool execution halted.")}
                      </p>
                    </div>
                  )}

                  {isExpanded && (
                    <div className="pt-2 border-t border-border/40 space-y-2 text-[11px] font-mono animate-in fade-in">
                      {Boolean(data.action) && (
                        <div className="space-y-1 bg-muted/30 p-2 rounded border border-border/40">
                          <span className="text-muted-foreground font-semibold">Action Specification:</span>
                          <pre className="text-[10px] overflow-x-auto text-foreground custom-scrollbar">
                            {JSON.stringify(data.action, null, 2)}
                          </pre>
                        </div>
                      )}
                      <div className="space-y-1 bg-muted/20 p-2 rounded border border-border/30">
                        <span className="text-muted-foreground font-semibold">Full Event Payload:</span>
                        <pre className="text-[10px] overflow-x-auto text-foreground/80 custom-scrollbar">
                          {JSON.stringify(data, null, 2)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
