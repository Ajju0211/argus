"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  PauseCircle,
  Radio,
  RefreshCw,
  ShieldCheck,
  TerminalSquare,
  WifiOff,
} from "lucide-react";
import { AssessmentEvent } from "@/lib/types";
import { ConnectionStatus } from "@/lib/useAssessmentStream";

interface LiveRunPanesProps {
  events: AssessmentEvent[];
  connectionStatus: ConnectionStatus;
  isTerminal: boolean;
  assessmentStatus?: string;
  isReplaying?: boolean;
  replayCount?: number;
}

type DecisionEvent = {
  id: string;
  eventId: number;
  event: AssessmentEvent;
  timestamp: string;
  phase: string;
  summary: string;
  tool: string;
  evidence: boolean | null;
  findingKey?: string;
};

function asString(value: unknown): string {
  return typeof value === "string" ? value : value == null ? "" : String(value);
}

function getEventTool(evt: AssessmentEvent): string {
  const d = evt.data || {};
  const action = (d.action as Record<string, unknown>) || {};
  return (
    asString(d.tool) ||
    asString(d.tool_name) ||
    asString(action.tool_name) ||
    asString(evt.node) ||
    "system"
  );
}

function getEventPhase(evt: AssessmentEvent): string {
  const d = evt.data || {};
  const explicit = asString(d.phase);
  if (explicit) return explicit;
  const n = asString(evt.node).toLowerCase();
  if (n === "recon") return "recon";
  if (n === "plan_action" || n === "normalize_observations") return "planning";
  if (n === "policy_gate") return "policy";
  if (n === "execute_tool") return "execution";
  if (n === "verify_finding") return "verification";
  if (n === "evaluate_completion") return "completion";
  if (n === "report") return "reporting";
  return n || "system";
}

function formatPhase(phase: string): string {
  const p = (phase || "event").replace(/[_-]+/g, " ").trim();
  if (!p) return "Event";
  return p.charAt(0).toUpperCase() + p.slice(1);
}

function getEventSummary(evt: AssessmentEvent): string {
  const d = evt.data || {};
  const explicit = asString(d.summary);
  if (explicit) return explicit;
  const msg = asString(d.message) || asString(evt.message);
  if (msg) return msg;
  return evt.eventType.replace(/_/g, " ");
}

function getEventEvidence(evt: AssessmentEvent): boolean | null {
  const d = evt.data || {};
  if (d.evidence === true) return true;
  if (d.evidence === false) return false;
  return null;
}

function getFindingKey(evt: AssessmentEvent): string | undefined {
  const d = evt.data || {};
  const finding = (d.finding as Record<string, unknown>) || {};
  const id = asString(finding.finding_id) || asString(finding.id) || asString(d.finding_id);
  if (id) return id;
  const title = asString(finding.title);
  const asset = asString(finding.affected_asset);
  if (title || asset) return `${title}::${asset}`;
  return undefined;
}

function formatTime(ts: string): string {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts || "--:--:--";
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function isTerminalEligible(evt: AssessmentEvent): boolean {
  if (evt.eventType !== "tool_output" && evt.eventType !== "tool_failed") return false;
  const raw = evt.data?.raw_output;
  return typeof raw === "string" && raw.length > 0;
}

function isDecisionEvent(evt: AssessmentEvent): boolean {
  const t = evt.eventType;
  if (
    t === "node_transition" ||
    t === "stream_closed" ||
    t === "replay_started" ||
    t === "replay_complete" ||
    t === "tool_output" ||
    t === "finding_confirmed"
  ) {
    return false;
  }
  if (t === "tool_completed" && evt.data?.failed === true) {
    // tool_failed event represents the failed attempt card; avoid duplicate
    return false;
  }
  const keep = new Set([
    "assessment_created",
    "assessment_queued",
    "assessment_requeued",
    "mode_selected",
    "preflight",
    "scope_validated",
    "assessment_started",
    "assessment_paused",
    "assessment_resumed",
    "cancel_requested",
    "assessment_completed",
    "assessment_failed",
    "recon_started",
    "recon_completed",
    "planning_started",
    "research_intel",
    "action_proposed",
    "action_approved",
    "action_blocked",
    "replan",
    "diagnosis",
    "recovery_started",
    "tool_started",
    "tool_completed",
    "tool_failed",
    "observation_discovered",
    "service_discovered",
    "verification_started",
    "verification_layer",
    "finding_verified",
    "finding_rejected",
    "completion_check",
    "report_generated",
    "langfuse_trace_linked",
  ]);
  return keep.has(t);
}

function useAutoScroll(deps: unknown[]) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [autoScroll, setAutoScroll] = useState(true);

  const onScroll = () => {
    const el = ref.current;
    if (!el) return;
    const threshold = 24;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= threshold;
    setAutoScroll(atBottom);
  };

  useEffect(() => {
    const el = ref.current;
    if (!el || !autoScroll) return;
    el.scrollTop = el.scrollHeight;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { ref, autoScroll, onScroll };
}

export function computeVerifiedFindingsFromEvents(events: AssessmentEvent[]): number {
  const keys = new Set<string>();
  for (const evt of events) {
    if (evt.eventType !== "finding_verified") continue;
    if (getEventEvidence(evt) !== true) continue;
    const key = getFindingKey(evt) || `evt-${evt.id}`;
    keys.add(key);
  }
  return keys.size;
}

function phaseTone(phase: string): string {
  switch ((phase || "").toLowerCase()) {
    case "recon":
      return "border-sky-500/30 bg-sky-500/10 text-sky-300";
    case "planning":
      return "border-violet-500/30 bg-violet-500/10 text-violet-300";
    case "policy":
      return "border-amber-500/30 bg-amber-500/10 text-amber-300";
    case "execution":
      return "border-cyan-500/30 bg-cyan-500/10 text-cyan-300";
    case "verification":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
    case "recovery":
      return "border-orange-500/30 bg-orange-500/10 text-orange-300";
    case "reporting":
    case "completion":
      return "border-indigo-500/30 bg-indigo-500/10 text-indigo-300";
    default:
      return "border-border/70 bg-muted/30 text-muted-foreground";
  }
}

function StreamStateChip({
  icon,
  label,
  tone,
}: {
  icon: React.ReactNode;
  label: string;
  tone: "ok" | "warn" | "danger" | "neutral";
}) {
  const cls =
    tone === "ok"
      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
      : tone === "warn"
      ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
      : tone === "danger"
      ? "border-rose-500/30 bg-rose-500/10 text-rose-300"
      : "border-border/70 bg-muted/30 text-muted-foreground";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium ${cls}`}>
      {icon}
      <span>{label}</span>
    </span>
  );
}

export default function LiveRunPanes({
  events,
  connectionStatus,
  isTerminal,
  assessmentStatus,
  isReplaying,
  replayCount,
}: LiveRunPanesProps) {
  const [expandedCards, setExpandedCards] = useState<Set<string>>(new Set());
  const [isStalled, setIsStalled] = useState(false);
  const lastEventAtRef = useRef<number>(Date.now());

  const terminalEvents = useMemo(() => events.filter(isTerminalEligible), [events]);

  const decisionEvents = useMemo(() => {
    const out: DecisionEvent[] = [];
    const seenVerified = new Set<string>();
    for (const evt of events) {
      if (!isDecisionEvent(evt)) continue;
      const evidence = getEventEvidence(evt);
      const findingKey = evt.eventType === "finding_verified" ? getFindingKey(evt) : undefined;
      if (evt.eventType === "finding_verified" && evidence === true && findingKey) {
        if (seenVerified.has(findingKey)) continue;
        seenVerified.add(findingKey);
      }
      out.push({
        id: `${evt.eventType}:${evt.id}`,
        eventId: evt.id,
        event: evt,
        timestamp: asString((evt.data?.timestamp as string) || evt.timestamp),
        phase: getEventPhase(evt),
        summary: getEventSummary(evt),
        tool: getEventTool(evt),
        evidence,
        findingKey,
      });
    }
    return out.sort((a, b) => a.eventId - b.eventId);
  }, [events]);

  const terminalScroll = useAutoScroll([terminalEvents.length, terminalEvents[terminalEvents.length - 1]?.id]);
  const feedScroll = useAutoScroll([decisionEvents.length, decisionEvents[decisionEvents.length - 1]?.eventId]);

  const toggleCard = (id: string) => {
    setExpandedCards((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const runActive = !isTerminal && (assessmentStatus === "RUNNING" || assessmentStatus === "QUEUED" || assessmentStatus === "READY" || !assessmentStatus);
  const isDisconnected = connectionStatus === "DISCONNECTED";
  const isConnecting = connectionStatus === "CONNECTING";
  const lastEventKey = `${events.length}:${events[events.length - 1]?.id ?? "none"}`;

  useEffect(() => {
    lastEventAtRef.current = Date.now();
    setIsStalled(false);
  }, [lastEventKey]);

  useEffect(() => {
    const stallEligible =
      !isTerminal &&
      assessmentStatus === "RUNNING" &&
      connectionStatus === "LIVE" &&
      !isReplaying;
    if (!stallEligible) {
      setIsStalled(false);
      return;
    }
    const STALL_AFTER_MS = 45_000;
    const tick = () => {
      const elapsed = Date.now() - lastEventAtRef.current;
      setIsStalled(elapsed >= STALL_AFTER_MS);
    };
    tick();
    const timer = window.setInterval(tick, 5_000);
    return () => window.clearInterval(timer);
  }, [assessmentStatus, connectionStatus, isReplaying, isTerminal, lastEventKey]);

  const verifiedCount = useMemo(() => computeVerifiedFindingsFromEvents(events), [events]);
  const failedDecisionCount = useMemo(
    () => decisionEvents.filter((d) => d.evidence === false).length,
    [decisionEvents]
  );

  const statusNotice = isDisconnected
    ? { text: "Connection lost — retrying to reconnect the live stream.", tone: "danger" as const, icon: <WifiOff className="h-3.5 w-3.5" /> }
    : isConnecting
    ? { text: "Connecting — syncing the live event stream.", tone: "info" as const, icon: <RefreshCw className="h-3.5 w-3.5 animate-spin" /> }
    : isReplaying
    ? { text: `Catching up — replaying ${replayCount || 0} saved event${(replayCount || 0) === 1 ? "" : "s"}.`, tone: "info" as const, icon: <RefreshCw className="h-3.5 w-3.5 animate-spin" /> }
    : isStalled
    ? { text: "Run stalled — connected, but no new events have arrived recently.", tone: "danger" as const, icon: <AlertOctagon className="h-3.5 w-3.5" /> }
    : null;

  const streamChip = isDisconnected
    ? { label: "Disconnected", tone: "danger" as const, icon: <WifiOff className="h-3.5 w-3.5" /> }
    : isConnecting
    ? { label: "Connecting", tone: "warn" as const, icon: <RefreshCw className="h-3.5 w-3.5 animate-spin" /> }
    : isReplaying
    ? { label: "Replaying", tone: "warn" as const, icon: <RefreshCw className="h-3.5 w-3.5 animate-spin" /> }
    : isStalled
    ? { label: "Stalled", tone: "danger" as const, icon: <AlertOctagon className="h-3.5 w-3.5" /> }
    : runActive
    ? { label: "Live stream", tone: "ok" as const, icon: <Radio className="h-3.5 w-3.5" /> }
    : isTerminal
    ? { label: "Run ended", tone: "neutral" as const, icon: <Circle className="h-3.5 w-3.5" /> }
    : { label: "Idle", tone: "neutral" as const, icon: <Circle className="h-3.5 w-3.5" /> };

  return (
    <section className="rounded-xl border border-border/80 bg-card shadow-sm overflow-hidden">
      <header className="border-b border-border/60 bg-muted/15 px-4 py-3 sm:px-5 space-y-3">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2 text-foreground">
              <Activity className="h-4 w-4 text-primary shrink-0" />
              <h2 className="text-sm font-semibold tracking-tight">Live execution</h2>
              {runActive && !isDisconnected && !isStalled ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                  <span className="relative flex h-1.5 w-1.5">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-70" />
                    <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  </span>
                  live
                </span>
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground max-w-3xl leading-relaxed">
              Command output shows raw tool transcripts exactly as produced. Decision log explains what the agent did with those results, including verified evidence and failed attempts.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <StreamStateChip icon={streamChip.icon} label={streamChip.label} tone={streamChip.tone} />
            <span className="inline-flex items-center gap-1.5 rounded-md border border-border/70 bg-background/60 px-2 py-1 text-[11px] font-mono text-muted-foreground">
              <TerminalSquare className="h-3.5 w-3.5" />
              {terminalEvents.length} output{terminalEvents.length === 1 ? "" : "s"}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-border/70 bg-background/60 px-2 py-1 text-[11px] font-mono text-muted-foreground">
              <Activity className="h-3.5 w-3.5" />
              {decisionEvents.length} decision{decisionEvents.length === 1 ? "" : "s"}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] font-mono text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              {verifiedCount} verified
            </span>
            {failedDecisionCount > 0 && (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-mono text-rose-300">
                <AlertOctagon className="h-3.5 w-3.5" />
                {failedDecisionCount} failed
              </span>
            )}
          </div>
        </div>

        {/* Inline stream state is shown inside each pane for clarity */}
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-border/60">
        {/* Command output / terminal */}
        <section className="lg:col-span-3 flex flex-col min-h-[420px] h-[640px] bg-[#090d12]">
          <div className="flex items-center justify-between gap-3 border-b border-white/10 px-4 py-2.5">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wide text-zinc-200">
                <TerminalSquare className="h-3.5 w-3.5 text-emerald-400" />
                Command output
              </div>
              <p className="text-[11px] text-zinc-400 mt-0.5">Raw tool transcripts, newest at the bottom</p>
            </div>
            <span className="text-[10px] font-mono text-zinc-500 shrink-0">{terminalEvents.length} event{terminalEvents.length === 1 ? "" : "s"}</span>
          </div>

          {statusNotice && (
            <div
              className={`mx-3 mt-3 flex items-start gap-2 rounded-md border px-2.5 py-2 text-[11px] ${
                statusNotice.tone === "danger"
                  ? "border-rose-500/30 bg-rose-500/10 text-rose-200"
                  : "border-sky-500/30 bg-sky-500/10 text-sky-200"
              }`}
              role="status"
            >
              <span className="mt-0.5 shrink-0">{statusNotice.icon}</span>
              <span>{statusNotice.text}</span>
            </div>
          )}
          <div
            ref={terminalScroll.ref}
            onScroll={terminalScroll.onScroll}
            className="flex-1 overflow-auto p-3 font-mono text-[11px] leading-5 text-[#d7dde5] custom-scrollbar"
          >
            {terminalEvents.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-zinc-500 gap-2 text-center px-6">
                <TerminalSquare className="h-6 w-6 opacity-40" />
                <div className="space-y-1">
                  <p className="text-xs text-zinc-300">No tool output yet</p>
                  <p className="text-[11px] text-zinc-500">When commands run, their full stdout/stderr will appear here with timestamps and tool names.</p>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                {terminalEvents.map((evt) => {
                  const raw = asString(evt.data?.raw_output);
                  const tool = getEventTool(evt);
                  const ts = formatTime(asString((evt.data?.timestamp as string) || evt.timestamp));
                  const lines = raw.split("\n");
                  const failed = evt.eventType === "tool_failed" || evt.data?.failed === true;
                  return (
                    <div key={`term-${evt.id}`} className="rounded-md border border-white/8 bg-white/[0.02] overflow-hidden">
                      <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 border-b border-white/8 bg-white/[0.02] text-[10px] text-zinc-400">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-mono text-zinc-500">{ts}</span>
                          <span className="font-mono text-cyan-300">[{tool}]</span>
                          {failed ? (
                            <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0 text-[10px] text-rose-300">
                              <AlertOctagon className="h-3 w-3" /> failed
                            </span>
                          ) : null}
                        </div>
                        <span className="text-zinc-500 shrink-0">{lines.length} line{lines.length === 1 ? "" : "s"}</span>
                      </div>
                      <div className="p-2.5 whitespace-pre-wrap break-all">
                        {lines.map((line, idx) => (
                          <div key={`${evt.id}-${idx}`}>
                            <span className="text-[#6b7280]">{ts}</span>{" "}
                            <span className="text-[#22d3ee]">[{tool}]</span>{" "}
                            <span className={failed ? "text-rose-100/90" : undefined}>{line}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {!terminalScroll.autoScroll && terminalEvents.length > 0 && (
            <div className="px-3 py-1.5 text-[11px] text-amber-300 border-t border-white/10 bg-amber-500/10 flex items-center gap-1.5">
              <PauseCircle className="h-3.5 w-3.5" />
              Auto-scroll paused. Scroll to the bottom to resume live output.
            </div>
          )}
        </section>

        {/* Decision log */}
        <section className="lg:col-span-2 flex flex-col min-h-[420px] h-[640px] bg-card">
          <div className="flex items-center justify-between gap-3 border-b border-border/60 px-4 py-2.5 bg-muted/10">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wide text-foreground">
                <Activity className="h-3.5 w-3.5 text-primary" />
                Decision log
              </div>
              <p className="text-[11px] text-muted-foreground mt-0.5">Agent choices, outcomes, and verified evidence</p>
            </div>
            <span className="text-[10px] font-mono text-muted-foreground shrink-0">{decisionEvents.length} item{decisionEvents.length === 1 ? "" : "s"}</span>
          </div>

          {statusNotice && (
            <div
              className={`mx-3 mt-3 flex items-start gap-2 rounded-md border px-2.5 py-2 text-[11px] ${
                statusNotice.tone === "danger"
                  ? "border-rose-500/30 bg-rose-500/10 text-rose-200"
                  : "border-sky-500/30 bg-sky-500/10 text-sky-200"
              }`}
              role="status"
            >
              <span className="mt-0.5 shrink-0">{statusNotice.icon}</span>
              <span>{statusNotice.text}</span>
            </div>
          )}
          <div
            ref={feedScroll.ref}
            onScroll={feedScroll.onScroll}
            className="flex-1 overflow-auto p-3 space-y-2.5 custom-scrollbar"
          >
            {decisionEvents.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-muted-foreground gap-2 text-center px-6">
                <Activity className="h-6 w-6 opacity-40" />
                <div className="space-y-1">
                  <p className="text-xs text-foreground/80">No decisions yet</p>
                  <p className="text-[11px] text-muted-foreground">Planning steps, tool actions, verifications, and outcomes will appear here as the run progresses.</p>
                </div>
              </div>
            ) : (
              decisionEvents.map((item) => {
                const expanded = expandedCards.has(item.id);
                const isVerified = item.evidence === true;
                const isFailed = item.evidence === false;
                const actionPayload =
                  item.event.data?.action || item.event.data?.arguments || item.event.data?.argv || item.event.data?.target
                    ? {
                        action: item.event.data?.action,
                        arguments: item.event.data?.arguments ?? (item.event.data?.action as any)?.arguments,
                        argv: item.event.data?.argv,
                        target: item.event.data?.target,
                      }
                    : null;

                return (
                  <article
                    key={item.id}
                    className={`rounded-lg border p-3 text-xs transition-colors ${
                      isVerified
                        ? "border-emerald-500/30 bg-emerald-500/[0.06]"
                        : isFailed
                        ? "border-rose-500/30 bg-rose-500/[0.06]"
                        : "border-border/70 bg-background/40"
                    }`}
                  >
                    <div className="flex items-start gap-2">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium ${phaseTone(item.phase)}`}>
                            {formatPhase(item.phase)}
                          </span>
                          <span className="text-[10px] font-mono text-muted-foreground">{formatTime(item.timestamp)}</span>
                          {item.tool && item.tool !== "system" && (
                            <span className="text-[10px] font-mono text-muted-foreground">
                              <span className="text-foreground/70">{item.tool}</span>
                            </span>
                          )}
                          {isVerified && (
                            <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                              <CheckCircle2 className="h-3 w-3" /> +1 verified finding
                            </span>
                          )}
                          {isFailed && (
                            <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 text-[10px] font-medium text-rose-300">
                              <AlertOctagon className="h-3 w-3" /> attempt failed
                            </span>
                          )}
                        </div>

                        <p className="text-[13px] leading-relaxed text-foreground/95">{item.summary}</p>
                        <p className="text-[10px] font-mono text-muted-foreground">{item.event.eventType}</p>
                      </div>

                      <button
                        type="button"
                        onClick={() => toggleCard(item.id)}
                        className="mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/60 bg-background/50 text-muted-foreground hover:text-foreground hover:bg-muted/50 transition-colors"
                        aria-label={expanded ? "Collapse details" : "Expand details"}
                        aria-expanded={expanded}
                        title={expanded ? "Hide raw details" : "Show full raw details"}
                      >
                        {expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </button>
                    </div>

                    {expanded && (
                      <div className="mt-3 space-y-3 border-t border-border/50 pt-3">
                        <div className="grid grid-cols-1 gap-1.5 text-[10px] font-mono text-muted-foreground sm:grid-cols-2">
                          <div><span className="text-foreground/70">Event id</span><div className="text-foreground/90">{item.event.id}</div></div>
                          <div><span className="text-foreground/70">Timestamp</span><div className="text-foreground/90 break-all">{item.timestamp}</div></div>
                          {item.event.node ? <div><span className="text-foreground/70">Node</span><div className="text-foreground/90">{item.event.node}</div></div> : null}
                          {item.tool ? <div><span className="text-foreground/70">Tool</span><div className="text-foreground/90">{item.tool}</div></div> : null}
                        </div>

                        {actionPayload && (
                          <div className="rounded-md border border-border/60 bg-muted/20 overflow-hidden">
                            <div className="px-3 py-2 text-[11px] font-medium text-foreground/90 border-b border-border/50">Tool call / action</div>
                            <pre className="p-3 text-[10px] font-mono whitespace-pre-wrap break-all overflow-auto max-h-56 custom-scrollbar text-foreground/90">
{JSON.stringify(actionPayload, null, 2)}
                            </pre>
                          </div>
                        )}

                        {typeof item.event.data?.raw_output === "string" && item.event.data.raw_output.length > 0 && (
                          <div className="rounded-md border border-border/60 bg-[#0b0f14] overflow-hidden">
                            <div className="px-3 py-2 text-[11px] font-medium text-zinc-200 border-b border-white/10 bg-white/[0.02]">Full output</div>
                            <pre className="p-3 text-[10px] font-mono whitespace-pre-wrap break-all overflow-auto max-h-64 custom-scrollbar text-[#d7dde5]">
{asString(item.event.data?.raw_output)}
                            </pre>
                          </div>
                        )}

                        <div className="rounded-md border border-border/60 bg-muted/20 overflow-hidden">
                          <div className="px-3 py-2 text-[11px] font-medium text-foreground/90 border-b border-border/50">Full raw event data</div>
                          <pre className="p-3 text-[10px] font-mono whitespace-pre-wrap break-all overflow-auto max-h-64 custom-scrollbar text-foreground/90">
{JSON.stringify(item.event.data, null, 2)}
                          </pre>
                        </div>
                      </div>
                    )}
                  </article>
                );
              })
            )}
          </div>

          {!feedScroll.autoScroll && decisionEvents.length > 0 && (
            <div className="px-3 py-1.5 text-[11px] text-amber-600 dark:text-amber-300 border-t border-border/60 bg-amber-500/10 flex items-center gap-1.5">
              <PauseCircle className="h-3.5 w-3.5" />
              Auto-scroll paused. Scroll to the bottom to resume new decisions.
            </div>
          )}
        </section>
      </div>
    </section>
  );
}
