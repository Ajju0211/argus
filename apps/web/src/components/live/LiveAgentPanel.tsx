"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Circle,
  Crosshair,
  FileSearch,
  Radar,
  ShieldCheck,
  Wrench,
  AlertTriangle,
  Brain,
  AlertOctagon,
  Clock,
  Sparkles,
  ArrowRight,
  ShieldAlert,
} from "lucide-react";
import { AssessmentDetail, AssessmentEvent } from "@/lib/types";
import { ConnectionStatus } from "@/lib/useAssessmentStream";
import { Badge } from "@/components/ui/badge";

interface LiveAgentPanelProps {
  assessment: AssessmentDetail;
  events: AssessmentEvent[];
  connectionStatus: ConnectionStatus;
}

const PIPELINE = [
  { key: "validate_scope", label: "Scope Guard", icon: ShieldCheck },
  { key: "recon", label: "Reconnaissance", icon: Radar },
  { key: "plan_action", label: "Autonomous Plan", icon: Crosshair },
  { key: "policy_gate", label: "Policy Firewall", icon: ShieldCheck },
  { key: "execute_tool", label: "Tool Execution", icon: Wrench },
  { key: "verify_finding", label: "Proof Verification", icon: FileSearch },
  { key: "report", label: "Deliverable", icon: FileSearch },
];

const ACTIVE_STEP: Record<string, string> = {
  recon_started: "recon",
  recon_completed: "recon",
  planning_started: "plan_action",
  action_proposed: "plan_action",
  action_approved: "execute_tool",
  tool_started: "execute_tool",
  tool_completed: "verify_finding",
  verification_started: "verify_finding",
  recovery_started: "verify_finding",
  finding_verified: "verify_finding",
  completion_check: "verify_finding",
  report_generated: "report",
  assessment_completed: "report",
};

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function actionTarget(action?: Record<string, unknown>): string {
  if (!action) return "";
  const host = asString(action.target_host);
  const port = action.target_port;
  if (host && port) return `${host}:${port}`;
  return host || "";
}

function formatElapsed(createdAt?: string, completedAt?: string | null): string {
  if (!createdAt) return "00:00";
  const start = new Date(createdAt).getTime();
  const end = completedAt ? new Date(completedAt).getTime() : Date.now();
  if (isNaN(start) || isNaN(end) || end < start) return "00:00";
  const totalSeconds = Math.max(0, Math.floor((end - start) / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function describeEvent(
  evt: AssessmentEvent | undefined,
  assessment: AssessmentDetail
): string {
  if (!evt) {
    if (assessment.status === "QUEUED") {
      return "Assessment is placed on durable worker queue. A background worker will start execution shortly.";
    }
    if (assessment.status === "RUNNING") {
      return "Connected to active assessment stream. Synchronizing execution state...";
    }
    return assessment.status === "COMPLETED" || assessment.status === "SUCCESS"
      ? "Autonomous assessment cycle finished. Cryptographic verification and client reports compiled."
      : "Connecting to agent telemetry feed...";
  }
  const data = evt.data || {};
  const action = (data.action as Record<string, unknown>) || undefined;

  switch (evt.eventType) {
    case "assessment_created":
      return "Assessment registered. Cryptographic scope boundaries and safety rules initialized.";
    case "assessment_started":
      return `Autonomous assessment loop active in ${data.simulation ? "simulated" : "live"} mode.`;
    case "scope_validated":
      return "Scope certified: target allowed, zero out-of-scope packet guarantee locked.";
    case "recon_started":
      return `Running network reconnaissance and service enumeration on ${assessment.target?.value || "the target"}...`;
    case "recon_completed":
      return `Reconnaissance finished: ${
        Array.isArray(data.assets) ? data.assets.length : 0
      } asset(s), ${Array.isArray(data.services) ? data.services.length : 0} open port(s) discovered.`;
    case "assessment_queued":
      return "Assessment queued. A background worker is executing the job independently.";
    case "assessment_requeued":
      return "Worker restarted — resuming assessment state seamlessly from durable checkpoint.";
    case "observation_discovered":
      return `Discovered ${asString(data.observation_type) || "observation"}: ${
        asString(data.url) || asString(data.target) || "target"
      }${data.port ? `:${String(data.port)}` : ""}.`;
    case "service_discovered":
      return `Discovered service: ${asString(data.host) || "host"}:${String(
        data.port ?? "?"
      )} (${asString(data.service) || "unknown"}).`;
    case "planning_started":
      return "Analyzing observations and formulating next tactical action proposal...";
    case "action_proposed":
      return `Planner proposed ${asString(action?.tool_name) || asString(data.tool_name) || "tool action"}${
        actionTarget(action) ? ` targeting ${actionTarget(action)}` : ""
      }.`;
    case "action_approved":
      return `Deterministic policy firewall evaluated and approved ${asString(action?.tool_name) || "the action"}.`;
    case "action_blocked":
      return `Policy firewall blocked action: ${asString(data.denied_reason) || "out-of-scope boundary restriction"}.`;
    case "tool_started":
      return `Executing ${asString(action?.tool_name) || "security tool"}${
        actionTarget(action) ? ` on ${actionTarget(action)}` : ""
      }...`;
    case "tool_completed":
      return `${asString(action?.tool_name) || "Tool execution"} completed successfully. Storing artifact in cryptographic vault.`;
    case "tool_failed":
      return `Tool execution reported non-zero return code or timeout. Entering adaptive diagnosis...`;
    case "verification_started":
      return `Verifying candidate vulnerability finding against multi-tier proof criteria...`;
    case "finding_verified":
      return `Security finding confirmed with cryptographic proof: "${asString(data.title) || "Vulnerability"}".`;
    case "completion_check":
      return "Evaluating assessment objective criteria, remaining surface, and budget...";
    case "report_generated":
      return "Executive penetration testing report and markdown deliverables compiled.";
    case "assessment_completed":
      return "Assessment completed successfully. All findings attested with cryptographic proof.";
    default:
      return evt.message || `Operational event: ${evt.eventType.replace(/_/g, " ")}.`;
  }
}

export function LiveAgentPanel({
  assessment,
  events,
  connectionStatus,
}: LiveAgentPanelProps) {
  const [, setClock] = useState(0);

  useEffect(() => {
    if (assessment.is_terminal) return;
    const timer = setInterval(() => setClock((n) => n + 1), 1000);
    return () => clearInterval(timer);
  }, [assessment.is_terminal]);

  const derived = useMemo(() => {
    const latest = events[events.length - 1];
    const latestAction = [...events]
      .reverse()
      .map((evt) => evt.data?.action as Record<string, unknown> | undefined)
      .find((action) => action && asString(action.tool_name));
    const latestFinding = [...events]
      .reverse()
      .map((evt) => evt.data?.finding as Record<string, unknown> | undefined)
      .find((finding) => finding && asString(finding.title));

    const visited = new Set<string>();
    events.forEach((evt) => {
      const node = evt.node || asString(evt.data?.node);
      if (node) visited.add(node);
      const mapped = ACTIVE_STEP[evt.eventType];
      if (mapped) visited.add(mapped === "execute_tool" ? "execute_tool" : mapped);
    });

    const activeStep =
      (latest && ACTIVE_STEP[latest.eventType]) ||
      latest?.node ||
      asString(latest?.data?.node) ||
      (assessment.is_terminal ? "report" : "validate_scope");

    const latestRationale = [...events]
      .reverse()
      .map((evt) => asString(evt.data?.rationale) || asString(evt.data?.last_rationale))
      .find((r) => Boolean(r));

    const latestErrorEvent = [...events]
      .reverse()
      .find(
        (evt) =>
          evt.eventType === "action_blocked" ||
          evt.eventType === "assessment_failed" ||
          evt.eventType === "recovery_started" ||
          Boolean(evt.data?.error) ||
          Boolean(evt.data?.denied_reason) ||
          Boolean(evt.data?.failed) ||
          Boolean(evt.data?.stop_reason)
      );

    return {
      latest,
      latestAction,
      latestFinding,
      latestRationale,
      latestErrorEvent,
      activeStep,
      visited,
    };
  }, [events, assessment]);

  const activeIndex = PIPELINE.findIndex((step) => step.key === derived.activeStep);
  const isLive = connectionStatus === "LIVE" || connectionStatus === "CONNECTING";

  return (
    <div className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden">
      {/* Header Bar: Autonomous State & Pipeline Stage Status */}
      <div className="px-4 py-3 sm:px-5 border-b border-border/60 bg-muted/20 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="relative flex h-2.5 w-2.5 shrink-0">
            {isLive && (
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60" />
            )}
            <span
              className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
                connectionStatus === "COMPLETED"
                  ? "bg-muted-foreground"
                  : connectionStatus === "PAUSED"
                  ? "bg-amber-500"
                  : connectionStatus === "DISCONNECTED"
                  ? "bg-rose-500"
                  : "bg-emerald-500"
              }`}
            />
          </span>
          <span className="text-xs font-semibold tracking-tight text-foreground flex items-center gap-1.5">
            <Activity className="h-3.5 w-3.5 text-primary" />
            Autonomous Execution Engine
          </span>
          <Badge
            variant="outline"
            className={`font-mono text-[10px] px-2 py-0.5 rounded-full ${
              connectionStatus === "LIVE"
                ? "text-emerald-500 border-emerald-500/30 bg-emerald-500/5"
                : connectionStatus === "DISCONNECTED"
                ? "text-rose-500 border-rose-500/30 bg-rose-500/5"
                : "text-muted-foreground border-border/60"
            }`}
          >
            {connectionStatus}
          </Badge>
        </div>

        {/* Runtime Statistics */}
        <div className="flex items-center gap-3 text-xs font-mono text-muted-foreground">
          <div className="flex items-center gap-1.5 bg-background/80 px-2.5 py-1 rounded border border-border/60">
            <Clock className="h-3 w-3 text-muted-foreground/70" />
            <span>
              {formatElapsed(
                assessment.created_at,
                assessment.is_terminal ? assessment.completed_at : null
              )}
            </span>
          </div>
          <div className="hidden sm:flex items-center gap-1.5 bg-background/80 px-2.5 py-1 rounded border border-border/60">
            <span className="text-muted-foreground/70">iteration</span>
            <span className="text-foreground font-semibold">
              {assessment.budget?.iterations_used ?? 0}
            </span>
            {assessment.budget?.max_iterations ? (
              <span className="text-muted-foreground/60">/ {assessment.budget.max_iterations}</span>
            ) : null}
          </div>
        </div>
      </div>

      <div className="p-4 sm:p-5 space-y-4">
        {/* Interactive Pipeline Stepper */}
        <div className="flex items-center gap-1 overflow-x-auto pb-1 custom-scrollbar">
          {PIPELINE.map((step, idx) => {
            const done = derived.visited.has(step.key) && idx < activeIndex;
            const active =
              idx === activeIndex ||
              (activeIndex === -1 && idx === 0 && !assessment.is_terminal);
            const Icon = step.icon;

            return (
              <div key={step.key} className="flex items-center gap-1 shrink-0">
                <div
                  className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-mono transition-all duration-200 ${
                    active
                      ? "border-primary/60 bg-primary/10 text-foreground font-semibold shadow-2xs"
                      : done
                      ? "border-emerald-500/30 bg-emerald-500/5 text-muted-foreground"
                      : "border-border/50 text-muted-foreground/50 bg-muted/10"
                  }`}
                >
                  {done ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                  ) : active ? (
                    <Icon className="h-3.5 w-3.5 text-primary animate-pulse shrink-0" />
                  ) : (
                    <Circle className="h-3.5 w-3.5 opacity-30 shrink-0" />
                  )}
                  <span>{step.label}</span>
                </div>
                {idx < PIPELINE.length - 1 && (
                  <ArrowRight className="h-3 w-3 text-border/60 shrink-0 mx-0.5" />
                )}
              </div>
            );
          })}
        </div>

        {/* Live Execution Hero Module: Current Action & AI Tactical Rationale */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
          {/* Left: Active Event & Tool Action */}
          <div className="rounded-lg border border-border/70 bg-muted/20 p-4 space-y-2.5">
            <div className="text-[11px] font-semibold tracking-wide uppercase text-muted-foreground flex items-center justify-between">
              <span>Operational Focus</span>
              {derived.latestAction && (
                <span className="font-mono text-[10px] text-foreground/80 bg-background/80 px-2 py-0.5 rounded border border-border/60">
                  {asString(derived.latestAction?.action_category) || "active execution"}
                </span>
              )}
            </div>

            <p className="text-xs sm:text-[13px] text-foreground leading-relaxed font-sans font-medium">
              {describeEvent(derived.latest, assessment)}
            </p>

            <div className="pt-2 border-t border-border/50 grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
              {/* Active Tool Chip */}
              <div className="flex items-center gap-1.5 min-w-0 bg-background/60 p-2 rounded border border-border/50">
                <Wrench className="h-3.5 w-3.5 text-amber-500 shrink-0" />
                <span className="text-muted-foreground text-[11px]">tool:</span>
                <span className="text-foreground font-semibold truncate">
                  {asString(derived.latestAction?.tool_name) || "none active"}
                </span>
              </div>

              {/* Target Focus Chip */}
              <div className="flex items-center gap-1.5 min-w-0 bg-background/60 p-2 rounded border border-border/50">
                <Crosshair className="h-3.5 w-3.5 text-sky-400 shrink-0" />
                <span className="text-muted-foreground text-[11px]">target:</span>
                <span className="text-foreground truncate select-all">
                  {actionTarget(derived.latestAction) || assessment.target?.value || "in-scope"}
                </span>
              </div>
            </div>
          </div>

          {/* Right: Agent Strategic Reasoning / Tactical Hypothesis */}
          <div className="rounded-lg border border-blue-500/30 bg-blue-500/5 p-4 flex flex-col justify-between space-y-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-blue-400">
              <Brain className="h-3.5 w-3.5 text-blue-400 shrink-0 animate-pulse" />
              <span>Planner Cognitive Rationale</span>
            </div>

            <div className="flex-1 text-xs text-foreground/90 font-sans leading-relaxed italic border-l-2 border-blue-500/40 pl-3 py-0.5">
              {derived.latestRationale ? (
                `"${derived.latestRationale}"`
              ) : (
                <span className="text-muted-foreground not-italic">
                  The model will state its tactical hypothesis and reasoning before every proposed tool action.
                </span>
              )}
            </div>

            {derived.latestFinding && (
              <div className="pt-2 border-t border-blue-500/20 flex items-center gap-2 text-[11px] font-mono text-emerald-400">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">Latest: {asString(derived.latestFinding.title) || "Finding verified"}</span>
              </div>
            )}
          </div>
        </div>

        {/* Diagnostic Alert (when execution halted or error occurred) */}
        {(derived.latestErrorEvent || assessment.status === "FAILED") && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3.5 flex items-start gap-3 text-xs">
            <AlertOctagon className="h-4 w-4 text-rose-500 shrink-0 mt-0.5" />
            <div className="space-y-1 min-w-0 flex-1">
              <div className="font-semibold text-rose-400 text-xs flex items-center gap-2">
                <span>Guardrail Notice</span>
                <Badge variant="outline" className="text-[10px] font-mono border-rose-500/30 text-rose-400">
                  {derived.latestErrorEvent?.eventType.replace(/_/g, " ").toUpperCase() || "HALTED"}
                </Badge>
              </div>
              <p className="text-foreground/90 text-xs leading-relaxed font-sans">
                {asString(derived.latestErrorEvent?.data?.denied_reason) ||
                  asString(derived.latestErrorEvent?.data?.error) ||
                  asString(derived.latestErrorEvent?.data?.stop_reason) ||
                  assessment.error ||
                  assessment.summary ||
                  "Assessment halted safely under SEC-01 fail-closed protection."}
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
